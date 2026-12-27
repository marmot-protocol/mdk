//! First app runtime bridge for Marmot.
//!
//! This crate wires `AccountHome` into the concrete local runtime pieces needed by
//! early app surfaces: encrypted session storage, Nostr MLS peeling, Nostr
//! transport publishing, and relay-backed app projections.

#![deny(clippy::large_enum_variant)]

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use cgka_traits::agent_text_stream::{
    AGENT_TEXT_STREAM_QUIC_RECEIVE_CAPABILITY, AGENT_TEXT_STREAM_QUIC_RECEIVE_FEATURE,
};
use cgka_traits::app_components::{
    ACCOUNT_DEVICES_COMPONENT_ID, ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
    AGENT_TEXT_STREAM_QUIC_COMPONENT_ID, DEVICE_ROSTER_COMPONENT_ID, GROUP_REINIT_COMPONENT_ID,
    LEAF_INSTANCE_COMPONENT_ID, NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID, NostrRoutingV1,
    default_group_components,
};
pub use cgka_traits::app_components::{
    GROUP_ADMIN_POLICY_COMPONENT, GROUP_ADMIN_POLICY_COMPONENT_ID, GROUP_AVATAR_URL_COMPONENT_ID,
    GROUP_BLOSSOM_IMAGE_COMPONENT, GROUP_BLOSSOM_IMAGE_COMPONENT_ID,
    GROUP_ENCRYPTED_MEDIA_V1_COMPONENT, GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID,
    GROUP_ENCRYPTED_MEDIA_V2_COMPONENT, GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID,
    GROUP_MESSAGE_RETENTION_COMPONENT, GROUP_MESSAGE_RETENTION_COMPONENT_ID,
    GROUP_PROFILE_COMPONENT, GROUP_PROFILE_COMPONENT_ID, NOSTR_ROUTING_COMPONENT,
    NOSTR_ROUTING_COMPONENT_ID,
};
pub use cgka_traits::app_event::AppMessageRetentionDecision;
use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_CHAT, MARMOT_APP_EVENT_KIND_GROUP_SYSTEM};
use cgka_traits::capabilities::{Capability, CapabilityRequirement, Feature, RequirementLevel};
use cgka_traits::engine::{GroupEvent, KeyPackage};
use cgka_traits::storage::{
    DisbandRequestStatus, DisbandTombstoneStorage, KeyPackageBundleStorage, MaintenanceStorage,
};
#[cfg(test)]
use cgka_traits::storage::{DisbandRequestStorage, LeaveRequestStorage};
use cgka_traits::transport::{TransportEnvelope, TransportMessage};
use cgka_traits::{
    GroupId, MemberId, MessageId, TransportEndpoint, TransportGroupSubscription,
    TransportPublishTarget,
};
use marmot_account::{AccountHome, AccountHomeError, AccountSetupKind, AccountSummary};
use marmot_session::{
    AccountDeviceRuntime, CanonicalizationPolicy, FeatureRegistry, KeyPackageEventDeletion,
    KeyPackagePublication, KeyPackagePublishError, KeyPackagePublishReceipt, KeyPackagePublisher,
    KeyPackageSlotWithdrawal, MissingInboxRouteCause, SessionConfig, TransportRoutingError,
    TransportRoutingPolicy, key_package_metadata,
};
use nostr_sdk::prelude::{
    EventBuilder, FinalizeUnsignedEvent, Kind, PublicKey, Tag, Timestamp as NostrTimestamp,
};
use rand::RngCore;
use rand::rngs::OsRng;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use storage_sqlite::{
    SecurePruneAppEventsResult, SqliteAccountStorage, SqliteSharedStorage, StoredAppMessageQuery,
    TimelineProjectionUpdate, TransportReconciliationRoute,
};
use transport_nostr_adapter::{
    KIND_MARMOT_INBOX_RELAY_LIST, KIND_MARMOT_KEY_PACKAGE, KIND_NIP65_RELAY_LIST,
    NostrAccountRelayListKind, NostrAccountRelayListPublication, NostrEventPublishRequest,
    NostrKeyPackagePublication, NostrKeyPackagePublisher, NostrNip65RelayListPublication,
    NostrNip65RelaySet, NostrRelayClient,
};
use transport_nostr_peeler::{EventVersion, NostrInboxSealer, NostrMlsPeeler, NostrTransportEvent};

mod close_registry;
mod unlinked_publish_gate;
mod user_blocks;
pub use runtime::RuntimeBlockListSubscription;
pub use user_blocks::{BlockListSnapshot, BlockedUser};
mod app_outcome;
mod network_check;
mod network_policy;
#[cfg(test)]
mod network_policy_tests;
mod network_proxy;
pub use network_check::{NetworkCheckOutcome, check_network_policy};
pub use network_policy::{
    NetworkPolicyKeyForget, NetworkPolicySave, install_network_policy, load_network_policy,
    reset_local_root, set_network_policy,
};
pub use transport_nostr_adapter::network_proxy::NetworkPolicy;
mod performance_timer;
mod usage_diagnostics;
pub use usage_diagnostics::configure_product_analytics_from_environment;
mod audit_log;
mod chat_presentation;
mod client;
mod config;
mod deployment;
pub use deployment::{
    MarmotDeployment, NEUTRAL_KEYCHAIN_SERVICE_NAME, OpenRankingProvider, PushServerKem,
    RelayEventLimit,
};
pub mod conversation_presentation;
mod conversions;
mod directory_resources;
#[cfg(test)]
mod directory_tests;
mod drafts;
mod emoji_sets;
mod local_submissions;
pub use local_submissions::{LocalSendAcceptance, LocalSendStatus};
mod backup_archive;
mod error;
#[cfg(any(test, feature = "test-support"))]
pub mod error_kind_table;
mod external_signer;
mod group_mirror;
mod groups;
mod history_bundle;
mod history_delivery;
mod history_notices;
pub use history_notices::{AccountRecoveryStatus, HistoryNotice, HistoryNoticeCause};
mod ids;
mod image_inspect;
mod invite_deliveries;
mod invite_plans;
mod key_package_records;
mod link_safety;
pub use link_safety::{
    LinkConfirmationReason, LinkDisplayHost, LinkVerdict, markdown_autolink_verdict,
    markdown_link_verdict,
};
#[cfg(test)]
mod local_open_test_gate;
mod media;
mod profile_pseudonyms;
#[cfg(feature = "media-benchmarks")]
#[doc(hidden)]
pub use media::MediaDownloadBenchmarkTransport;
mod audit_export_lifecycle;
mod messages;
mod moderation_reports;
pub use moderation_reports::{
    MODERATION_REPORT_EXPLANATION_MAX_CHARS, MODERATION_REPORT_IDEMPOTENCY_WINDOW,
    MODERATION_REPORT_RATE_LIMIT, MODERATION_REPORT_RATE_WINDOW, ModerationReportConfig,
    ModerationReportOrigin, ModerationReportOutcome, ModerationReportRetrySummary,
    ModerationReportStatus,
};
mod nip46;
mod nostr_secret;
mod nostr_verification;
pub use nip46::{Nip46Error, Nip46Permissions, Nip46Session, Nip46State, Nip46Status};
mod notifications;
#[cfg(test)]
mod observability_tests;
mod profile_publication;
mod relay_caps;
mod relay_event_limits;
mod relay_health;
mod relay_list_replication;
mod relay_repair;
mod root_closers;
mod root_runtime_lease;
mod runtime;
mod selected_relays;
pub use selected_relays::AccountSetupDestination;
mod small_state;
mod sqlcipher;
mod startup_diagnostics;
pub use startup_diagnostics::{
    NativeStartupObservation, NativeStartupOutcome, NativeStartupSnapshot, NativeStartupStage,
};
mod stickers;
#[cfg(any(test, feature = "test-support", feature = "test-policy-overrides"))]
mod test_support;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub use test_support::ManualSessionClock;
mod thread_placement;
mod unicode;
/// Named account-worker fences for tests: the host crates' tests and this
/// crate's own (mdk#3273).
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod worker_fences;

pub use cgka_traits::EventSizeClass;
pub use cgka_traits::engine::{
    SupersededIntentKind, SupersededIntentOutcome, SupersededIntentReport,
};
pub use cgka_traits::peeler::WelcomeReceivePolicy;
pub use cgka_traits::push_notifications::{
    PUSH_ENCRYPTED_TOKEN_V2_LEN, PUSH_NOTIFICATIONS_V2_CAPABILITY,
    PUSH_NOTIFICATIONS_V2_EXTENSION_TYPE, PUSH_NOTIFICATIONS_V2_FEATURE, PUSH_V2_KEM_ID,
};
pub use emoji_sets::{
    AppEmojiSet, AppEmojiSetAsset, AppEmojiSetCover, AppEmojiSetEmoji, AppEmojiSetInstallResult,
    AppEmojiSetSyncResult, AppEmojiSkip, AppEmojiSkipReason, AppInstalledCustomEmoji,
    AppInstalledCustomEmojiAsset, AppInstalledEmojiSetState, AppUserEmojiList, EMOJI_SET_KIND,
    EmojiSetInstallControl, EmojiSetInstallProgress, MAX_CUSTOM_EMOJI_SHORTCODE_BYTES,
    MAX_DISCOVERY_EMOJI_SETS, MAX_EMOJI_IMAGE_BYTES, MAX_EMOJI_PER_SET, MAX_INSTALLED_EMOJI_BYTES,
    MAX_INSTALLED_EMOJI_SET_BYTES, MAX_INSTALLED_EMOJI_SETS, USER_EMOJI_LIST_KIND,
    parse_emoji_set_input,
};
use external_signer::{AccountSigner, RegisteredExternalSigner};
pub use external_signer::{
    EXTERNAL_SIGNER_REJECTED, EXTERNAL_SIGNER_UNANSWERED, ExternalAccountSigner,
};
pub(crate) use groups::AppGroupImageInput;
pub use marmot_session::{
    AccountError, AccountIdentityProofRequest, AccountIdentityProofSigner,
    AccountIdentityProofV3ClassicalSigner, AccountIdentityProofV3Request,
    AccountIdentityProofV3Signer, MaintenanceTiming, MlDsa44ProofKeyPair, OversizedArtifact,
    OversizedEvent, ReInitAutoUpgradeTiers, SessionError,
};
pub use root_runtime_lease::{
    MARMOT_ROOT_RUNTIME_LOCK_FILE, MarmotRootRuntimeLease, PreparedMarmotRoot,
};
use runtime::account_worker::{AccountOpenProgress, AccountStartupProgress, AccountStartupStage};
pub(crate) use runtime::blocking_app_task;
pub use runtime::{
    AccountAttentionEntry, AccountAttentionSnapshot, AccountAttentionState, AccountAttentionTotal,
    AccountAttentionUnavailable, AccountManager, AccountSetup, AccountSetupReadiness,
    AccountSetupRequest, AccountSetupResult, AuditOtlpAttemptOutcome, BackgroundBackupOutcome,
    CatchUpAccountsSummary, ChatListUpdateTrigger, GroupLeaveFailure, LocalCleanupReport,
    ManagedAccount, MarmotAppEvent, MarmotAppRuntime, OnboardingAction, OnboardingCheckOutcome,
    OnboardingCheckPurpose, OnboardingCreatedInboxList, OnboardingDeviceDiscovery,
    OnboardingDevicePackage, OnboardingFinding, OnboardingFindingContext, OnboardingIssue,
    OnboardingOptions, OnboardingRelayCapability, OnboardingRelayRemovalReason,
    OnboardingRelayRepair, OnboardingRelayRepairMode, OnboardingRelayTag, OnboardingRelayTagChange,
    OnboardingRelayTagDisposition, OnboardingRelayTagRole, OnboardingRepairProposal,
    OnboardingSingleDeviceNotice, OnboardingSnapshot, OnboardingStatus, OnboardingStep,
    OnboardingStepState, OnboardingSubscription, RelayFailure, RuntimeAccountAttentionSubscription,
    RuntimeAccountError, RuntimeChatListSubscription, RuntimeChatListUpdate,
    RuntimeChatsSubscription, RuntimeEventsSubscription, RuntimeGroupEvent,
    RuntimeGroupStateSubscription, RuntimeMessageReceived, RuntimeMessageUpdate,
    RuntimeMessagesSubscription, RuntimeNotificationsSubscription, RuntimeProjectionUpdate,
    RuntimeRelayLivenessSubscription, RuntimeSharedServices, RuntimeTimelineMessageUpdate,
    RuntimeTimelineMessagesSubscription, SignOutOptions, SignOutOutcome, TimelineWindowHandle,
    WipeOutcome,
};
pub use runtime::{
    CHAT_LIST_WINDOW_INITIAL_ROWS, CHAT_LIST_WINDOW_MAX_ROWS, ChatListAnchorOutcome,
    ChatListCondition, ChatListFilter, ChatListFilterNode, ChatListPageDirection,
    ChatListQueryError, ChatListView, ChatListViewQuery, ChatListWindowError, ChatListWindowHandle,
    ChatListWindowSnapshot, MAX_CHAT_LIST_FILTER_DEPTH, MAX_CHAT_LIST_FILTER_GROUP_IDS,
    MAX_CHAT_LIST_FILTER_NODES, MAX_CHAT_LIST_FILTER_TEXT_BYTES, PresentedChatListUpdate,
    RuntimeChatListWindowSubscription, RuntimePresentedChatListSubscription,
};
pub use runtime::{
    CONVERSATION_WINDOW_MAX_ROWS, ConversationAnchor, ConversationOpenAnchorOutcome,
    ConversationOpenQuery, ConversationOpenReadState, ConversationOpenTarget,
    ConversationPageDirection, ConversationWindowError, ConversationWindowHandle,
    ConversationWindowRevision, ConversationWindowSnapshot, RuntimeConversationWindowSubscription,
};
pub(crate) use sqlcipher::SqlcipherDatabaseKind;
pub use stickers::{
    AppSticker, AppStickerAsset, AppStickerImportResult, AppStickerPack, AppStickerRef,
    AppStickerSyncResult, parse_sticker_pack_input, sticker_ref_from_message,
    sticker_ref_from_tags,
};
pub use storage_sqlite::{
    CHAT_LIST_DRAFT_PREVIEW_CHARS, ChatListDraftPreview, ChatListRowActions, ChatPinState,
    ChatPresentationVersion, ConversationOpenError, ConversationPresentation,
    PresentationResolution, PresentationSource, PresentationText, PresentedChatListSnapshot,
    PresentedChatRow, SelectedAvatar, SelectedChatPreview, TimelineMessageChange,
    TimelineRemoveReason, TimelineUpdateTrigger,
};

pub use audit_log::{
    AUDIT_LOG_DEFAULT_MAX_BYTES_PER_ACCOUNT, AUDIT_LOG_MAX_AGE_DAYS,
    AUDIT_LOG_MIN_MAX_BYTES_PER_ACCOUNT, AuditDeliveryBacklog, AuditDeliveryFailure,
    AuditDeliveryFailureKind, AuditDeliveryStatus, AuditLogDeleteOutcome, AuditLogFile,
    AuditLogRetention, AuditLogSettings, AuditLogSource, AuditLogTrackerUpdateResult,
    AuditOtlpTrackerResult,
};
pub use cgka_traits::{
    MARMOT_APP_EVENT_KIND_POLL, MARMOT_APP_EVENT_KIND_POLL_RESPONSE, PollOptionResult,
    PollProjection, PollType, PollVote, PollVotePage,
};
// The directly owned per-account client, for tests that drive it directly.
// Hosts reach accounts through `MarmotAppRuntime`; `wn sync` runs its one pass
// through `MarmotApp::sync_account`.
#[cfg(any(test, feature = "test-support"))]
pub use client::AppClient;
#[cfg(not(any(test, feature = "test-support")))]
pub(crate) use client::AppClient;
pub use client::{
    ExternalTreeInviteAcceptOutcome, ExternalTreeInviteHost, PendingExternalTreeInvite,
};

/// Post-quantum app wire parsers (`marmot-push-v2`, kind `478` PQ seed, and
/// kind `473` `HistoryDelivery`). Exposed for `test-support` harnesses.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub use client::account_pq_seed::{
    SeedMessage as AccountPqSeedMessage, decode as decode_account_pq_seed,
    encode as encode_account_pq_seed,
};
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub use groups::decode_received_event;
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub use history_delivery::{DeliveredBundle, HistoryDelivery, MAX_HISTORY_DELIVERY_CONTENT_BYTES};
/// Header checks that run on fetched image bytes before any tap: sticker and
/// custom-emoji assets, and avatars. Exposed for the fuzz harness (mdk#4221).
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub use image_inspect::{ImageRejection, InspectedImage, inspect_image};
/// The attachment-type sniffer that judges every received attachment's bytes,
/// in memory and through a reader. Exposed for the fuzz harness (mdk#4221).
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub use media::attachment_type::{Sniffed, sniff, sniff_bytes};
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub use media::avatar::validate as validate_avatar_image;
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub use notifications::push_v2::{
    GroupPushTokenRecordV2, PUSH_V2_MAX_NOTIFICATION_TRIGGER_B64_LEN,
    PUSH_V2_MAX_NOTIFICATION_TRIGGER_BYTES, PushGossipActionV2, PushTokenRemovalRecordV2,
    parse_encrypted_token_v2_header, parse_notification_trigger_parts_v2,
    parse_notification_trigger_rumor_v2, parse_push_gossip_v2, parse_push_repair_ask_v2,
};

/// How many account read-state publishes the test oracle checked in this
/// process (mdk#3273). The oracle runs only in marmot-app's own tests, so a
/// downstream crate's tests read zero here even after a worker published.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn read_state_oracle_checks() -> u64 {
    client::read_state::oracle::checks()
}
pub use cgka_traits::agent_events::{
    AGENT_EVENT_MAX_BYTES, AgentEventError, AgentItem, AgentItemState, AgentRequest,
    MARMOT_APP_EVENT_KIND_AGENT_ITEM, MARMOT_APP_EVENT_KIND_AGENT_REQUEST, is_agent_commentary,
};
#[cfg(feature = "test-policy-overrides")]
#[doc(hidden)]
pub use client::DevSealedHistoryBundle;
pub use client::backup_restore::{
    BackupHistoryAvailability, BackupRestoreId, BackupRestorePhase, BackupRestoreStatus,
    BackupRestoreWatch, BackupRestoreWords,
};
pub use client::backups::{BackupSettings, RecoveryWords};
pub use client::compromise_warning::{CompromiseWarningItem, CompromiseWarningReason};
#[cfg(feature = "test-policy-overrides")]
#[doc(hidden)]
pub use client::device_group::ConfirmedDeviceLink;
pub use client::device_group::{LinkedDevice, LinkedDeviceStatus};
pub use client::device_pairing::{
    ChatClosedToLinkedDevices, ChatClosedToLinkedDevicesReason, DeviceGroupMoveSibling,
    DeviceGroupMoveState, DeviceGroupMoveView, DeviceLinkAttempt, DeviceLinkAttemptState,
    DeviceLinkChoices, DeviceLinkEmoji, DeviceLinkEndReason, DeviceLinkOp, DeviceLinkPrompt,
    DeviceLinkPromptState, DeviceLinkSnapshot, LinkChatProgress, NewDeviceLinkState,
};
pub use client::device_security::{
    DeviceGroupDeviceKey, DeviceGroupSecurity, DeviceSecurityStatus, KeyPackageSlotStatus,
};
pub use client::history_imports::{ChatHistoryImport, ChatHistoryImportState};
pub use client::peer_pq_keys::{PeerPqKeyAlert, PeerPqKeyAlertSource};
pub use client::sign_ins::{SignInResponse, UnrecognizedSignIn, UnrecognizedSignInState};
pub(crate) use client::{ConvergenceScheduleState, EpochBackfillRunOutcome};
pub use config::{
    AttachmentAcquisitionMode, AttachmentAcquisitionPolicy, CursorPersistence, MarmotAppConfig,
    MarmotServiceEndpoints, RelayTelemetrySettings,
};
pub use drafts::{
    ChatListDraftVersion, MessageDraft, MessageDraftAttachment, MessageDraftAttachmentInput,
    MessageDraftAttachmentSummary, MessageDraftInvalidation, MessageDraftRevision,
    MessageDraftSummary, SelectedMessageDraft, SelectedMessageDraftAttachment,
    SelectedMessageDraftContent,
};
pub use error::{
    AccountCatchUpFailure, AppError, FullHistoryRepairIncompleteReason, MissingKeyPackageReason,
};
pub use groups::{
    AppAccountDevicesActivation, AppAccountDevicesBlock, AppAccountDevicesBlocker,
    AppAccountDevicesReadiness, AppBlobEndpoint, AppCreateGroupOptions, AppDisbandFailureReason,
    AppDisbandRequest, AppGroupAdminPolicyComponent, AppGroupAvatarUrlComponent,
    AppGroupConversationSnapshot, AppGroupEncryptedMediaComponent, AppGroupEncryptionStatus,
    AppGroupHydrationQuarantineReason, AppGroupImageComponent, AppGroupLifecycleState,
    AppGroupMemberIds, AppGroupMemberRecord, AppGroupMessageRetentionComponent, AppGroupMlsState,
    AppGroupNostrRoutingComponent, AppGroupOpaqueComponent, AppGroupProfileComponent,
    AppGroupRecord, AppGroupRoster, AppGroupRosterMember, AppGroupSystemEvent,
    AppInitialGroupImage, AppPreparedGroupImageUpload, AppPreparedGroupImageUploadState,
    AppPriorNostrRoute, AppProtocolProfile, AppQuarantinedGroup, AppReInitSuccessorStatus,
    DirectConversationOptions, GroupRecoveryStatus, GroupRejoinInvitation,
    GroupSystemEventProvenance, MAX_GROUP_MEMBER_IDS_PAGE_SIZE, PendingGroupInvite,
    REINIT_SUCCESSOR_NOTICE_DELAY_SECS, group_system_event_from_message,
};
pub use ids::{
    account_id_hex_from_ref, nprofile_for_account_id, npub_for_account_id, validate_relay_urls,
};
pub use invite_deliveries::{
    InviteDelivery, InviteDeviceDelivery, WelcomeCancelReason, WelcomeDeliveryProblem,
    WelcomeDeliveryState, WelcomeRelayCounts,
};
pub use invite_plans::{
    AppExpiredInvitation, AppInviteMembersOutcome, AppInvitePlan, AppInvitePlanBatch,
    AppInvitePlanHoldReason, AppInvitePlanInFlight, AppInvitePlanInFlightState,
    AppInvitePlanMember, AppInvitePlanMemberFailure, AppInvitePlanMemberStatus,
    AppInvitePlanSource, AppInvitePlanStatus, AppInviteTreeMode,
};
pub use marmot_observability::{
    AppPerformanceOperationSnapshot, AppPerformanceSnapshot, AppPerformanceTelemetry,
    DiagnosticsExporterStatus, DiagnosticsPermit, ExportHistogram, ExportMetricPoint,
    ExportMetricValue, HostPerformanceOperation, HostPerformanceOutcome,
    PRODUCT_DURATION_BOUNDS_MS, PRODUCT_OUTCOMES, PRODUCT_REGISTRY_VERSION, ProductAnalytics,
    ProductAnalyticsActivity, ProductAnalyticsError, ProductAnalyticsMetadata,
    ProductAnalyticsRuntimeConfig, ProductEvent, ProductEventMode, ProductEventSchema,
    ProductFamily, ProductObservation, ProductPropertyRule, ProductPropertySchema,
    ProductRecordResult, ProductUnit, RelayExportError, RelayTelemetryExportBatch,
    RelayTelemetryExportConfig, RelayTelemetryExporter, RelayTelemetryResource,
    RelayTelemetryRuntimeConfig, RuntimePerformanceOperation, RuntimePerformanceSnapshot,
    SyncErrorClass, SyncFailureClassification, SyncFailureCount, SyncFailureStage,
    USAGE_DIAGNOSTICS_DISCLOSURE, USAGE_DIAGNOSTICS_POLICY, UsageDiagnosticsDecision,
    UsageDiagnosticsSettings, UsageDiagnosticsStatus, approved_host_product_schemas,
    audit_otlp_sender, build_export_batch, build_export_batch_with_app_performance, metric_names,
    product_analytics, product_count_bucket, product_duration_bucket,
};
pub use media::attachment_type::{
    AttachmentDeclaredMatch, AttachmentKind, AttachmentOpenClass, AttachmentVerification,
    display_file_name,
};
pub use media::file_transfer::{
    MAX_FILE_MEDIA_CIPHERTEXT_BYTES, MediaFileTransferControl, MediaFileUploadAttachmentRequest,
    MediaFileUploadRequest,
};
pub use media::handoff::AttachmentHandoff;
pub use media::{
    ENCRYPTED_MEDIA_VERSION, EncryptedMediaVersion, MAX_ENCRYPTED_MEDIA_BLOB_BYTES,
    MAX_GROUP_IMAGE_BYTES, MAX_GROUP_IMAGE_DIMENSION, MAX_GROUP_IMAGE_PIXELS,
    MediaAttachmentOutcome, MediaAttachmentReference, MediaAttachmentRejection,
    MediaAttachmentRejectionKind, MediaDownloadResult, MediaLocator, MediaUploadAttachmentRequest,
    MediaUploadAttachmentResult, MediaUploadRequest, MediaUploadResult,
    media_attachment_from_imeta_tag, media_attachment_outcomes_from_media_json,
    media_attachment_outcomes_from_tags, parse_media_attachment,
};
pub use messages::{is_reserved_app_event_kind, tag_value, tag_values};
pub use nostr_directory::Directory;
pub use nostr_directory::error::DirectoryError;
#[cfg(test)]
pub(crate) use nostr_directory::relays_from_relay_list_event;
pub use nostr_directory::{
    AccountRelayListState, AccountRelayListStatus, FetchedKeyPackage, MissingRelayListKind,
};
pub use nostr_directory::{
    CachedIdentityProjection, DirectoryKeyPackage, FollowAvailability, FollowAvailabilityPage,
    FollowAvailabilityRefreshPhase, FollowAvailabilityRefreshStatus, FollowAvailabilitySource,
    FollowAvailabilityState, MAX_CACHED_IDENTITY_PAGE_SIZE, MAX_FOLLOW_AVAILABILITY_PAGE_SIZE,
    MAX_FOLLOW_AVAILABILITY_RELAY_FETCHES, MAX_FOLLOW_AVAILABILITY_TARGETS, MatchQuality,
    MatchedField, MemberKeyPackagePrewarmSummary, MemberResolutionOutcome, MemberResolutionPolicy,
    MemberResolutionStatus, OFF_GRAPH_SEARCH_RADIUS, SearchUpdateTrigger,
    UserDirectoryLocalAccount, UserDirectoryRecord, UserDirectoryRefresh,
    UserDirectorySearchResult, UserProfileMetadata, UserSearchParams, UserSearchSubscription,
    UserSearchUpdate, sort_user_search_results,
};
pub use nostr_directory::{
    DecodedReference, ReferenceContext, ReferenceDecodeError, ReferenceTarget, decode_reference,
};
pub(crate) use nostr_directory::{KIND_NOSTR_CONTACT_LIST, KIND_NOSTR_METADATA};
pub use nostr_directory::{
    MAX_PUBLIC_EVENT_REFERENCES, PublicEventPreview, PublicEventPreviewRead,
};
pub(crate) use nostr_directory::{
    push_unique_strings, relay_list_state_from_event, sort_directory_records,
};
pub use nostr_secret::is_nostr_secret;
pub use nostr_verification::verify_public_nostr_event_json;
pub use notifications::push_v2::{
    PUSH_V2_SERVER_KEM_PK_LEN, PUSH_V2_SERVER_KEY_ID_LEN, PUSH_VERSION_V2,
    build_notification_gift_wrap_v2, build_notification_rumor_content_v2, encrypted_push_token_v2,
    push_v2_server_key_id,
};
pub use notifications::{
    BackgroundNotificationCollection, ChatNotificationMode, ChatNotificationSettings,
    GroupPushDebugInfo, GroupPushTokenDebugEntry, GroupPushTokenRecord,
    KIND_MARMOT_NOTIFICATION_RUMOR, KIND_MARMOT_NOTIFICATION_SERVER_RELAYS,
    LocalPushRegistrationDebug, MARMOT_APP_EVENT_KIND_PUSH_TOKEN_LIST,
    MARMOT_APP_EVENT_KIND_PUSH_TOKEN_REMOVAL, MARMOT_APP_EVENT_KIND_PUSH_TOKEN_UPDATE,
    NotificationCollectionStatus, NotificationSettings, NotificationSubscriptionEvent,
    NotificationTrafficClass, NotificationTrigger, NotificationUpdate, NotificationUser,
    NotificationWakeSource, PUSH_ENCRYPTED_TOKEN_LEN, PUSH_VERSION, PushPlatform, PushRegistration,
    PushRegistrationShareOutcome, PushRegistrationShareStatus, PushRegistrationSyncResult,
    PushServerKemConfig, build_notification_gift_wrap, build_notification_rumor_content,
    encrypted_push_token, local_push_token_fingerprint, parse_provider_token,
    push_token_fingerprint,
};
pub use profile_pseudonyms::{default_profile_pseudonym, random_profile_pseudonym};
pub use relay_health::{
    AccountRelayHealth, AccountRelayWarning, DEFAULT_RELAY_WARNING_SNOOZE_SECS,
    RelayCapabilitiesSummary, RelayHealthFault, RelayHealthRow, RelayHealthState,
    RelayListPresence, RelayNip11Status, RelayRepairAction, RelayRole, RelayWarningKind,
    RelayWarningSeverity,
};
pub use relay_repair::{
    RelayRepairApplyOutcome, RelayRepairEntry, RelayRepairMode, RelayRepairProposal,
    RelayRepairReason, RelayRepairScope, RelayRepairTagChange, RelayRepairTagDisposition,
};
pub use storage_sqlite::{
    BackupHistorySource, ChatConversationKind, ChatListAttachmentKind, ChatListAvatar,
    ChatListMessageDeliveryState, ChatListMessagePreview, ChatListQuery, ChatListRow,
    DeletionSource, ExistingDirectConversation, HistoryImportProvenance, HistoryImportSource,
    MAX_TIMELINE_LIMIT, SelfMembership, TimelineAttachmentType, TimelineEditHistoryPage,
    TimelineEditSummary, TimelineEditVersion, TimelineMessageQuery, TimelineMessageRecord,
    TimelinePage, TimelinePagination, TimelineReactionSummary, TimelineReplyPreview,
    TimelineThreadRef, TimelineUserReaction, select_reusable_direct_conversation,
};
#[cfg(test)]
use transport_nostr::DirectoryRelayEventRecord as RelayEventRecord;
pub use transport_nostr::{
    MarmotRelayPlane, MarmotRelayPlaneAccountAdapter, RelayEndpointClassification,
    RelayEndpointPolicy, RelayLiveness, RelayLivenessStatus, RelayPlaneHealth, RelayRollupEntry,
    RelayTelemetryRollup, RelayTelemetrySnapshot, retired_relay_hosts,
};
#[cfg(test)]
use transport_nostr_adapter::parse_nip65_relay_set;
pub use transport_nostr_adapter::{
    DurationHistogramSnapshot, HistogramBucket, NostrAdapterMetrics, RelayDeliverySpread,
    RelayDeliveryStats, RelayLabelResolution, RelayLatencyStats, RelayRecoveryStats,
    RelayRefusalStats, RelaySyncSnapshot, SubscriptionRefusalDisposition, SubscriptionRouteKind,
};

/// Member selection and the operation performed with the eligible members.
/// A nonempty roster with no eligible members has no operation.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GroupMemberResult<T> {
    pub operation: Option<T>,
    pub member_outcomes: Vec<MemberResolutionOutcome>,
}

/// Canonical group-create result at the host response boundary.
///
/// `chat_list_row` is the exact row committed with the app projection before
/// this value is returned. Hosts can navigate immediately without issuing a
/// read-after-create query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreatedGroup {
    pub group_id: GroupId,
    pub chat_list_row: ChatListRow,
}

/// Internal outcome used to preserve the legacy create API's post-canonical
/// success contract while the detailed API requires its durable projection.
#[derive(Clone, Debug)]
pub(crate) struct CanonicalCreatedGroup {
    pub group_id: GroupId,
    pub chat_list_row: Option<ChatListRow>,
}

impl CanonicalCreatedGroup {
    pub(crate) fn into_detailed(self) -> Result<CreatedGroup, AppError> {
        let group_id_hex = hex::encode(self.group_id.as_slice());
        let chat_list_row = self
            .chat_list_row
            .ok_or(AppError::CreatedGroupProjectionUnavailable(group_id_hex))?;
        Ok(CreatedGroup {
            group_id: self.group_id,
            chat_list_row,
        })
    }
}

fn chat_pin_error_from_storage(error: storage_sqlite::ChatPinError) -> AppError {
    match error {
        storage_sqlite::ChatPinError::Storage(error) => AppError::Storage(error),
        storage_sqlite::ChatPinError::UnknownGroup(group_id_hex) => {
            AppError::UnknownGroup(group_id_hex)
        }
        storage_sqlite::ChatPinError::ArchivedChat => {
            AppError::InvalidChatPin("archived chats cannot be pinned".to_owned())
        }
        storage_sqlite::ChatPinError::InvalidOrder(details) => AppError::InvalidChatPin(details),
    }
}

use conversions::{
    account_group_push_token_from_app, account_group_push_token_v2_from_app,
    account_push_registration_from_app, account_push_server_kem_config_from_app,
    account_push_token_tombstone_v2_from_app, account_state_from_stored,
    app_group_from_stored_group, app_message_record_from_stored, chat_notification_mode_to_account,
    chat_notification_settings_from_account, group_push_token_from_account,
    normalize_relay_telemetry_settings, notification_settings_from_account,
    pending_push_registration_removal_from_account, push_server_kem_config_from_account,
    relay_telemetry_settings_from_storage, relay_telemetry_settings_to_storage,
    stored_app_event_from_projection, stored_group_push_token_v2_from_account,
    stored_push_registration_from_account, stored_push_token_tombstone_v2_from_account,
    stored_state_from_account_state,
};
use ids::parse_account_id_hex;
use key_package_records::{
    account_key_package_record_from_fetched, account_key_package_relay_events_from_records,
    key_package_from_hex_with_optional_source, key_package_from_record, merge_key_package_records,
    parse_key_package_event_id_hex, publish_endpoints_from_bootstrap,
};
#[cfg(test)]
use key_package_records::{
    fresh_or_cached_key_package, select_key_packages_from_records, validated_cached_key_package,
};
use nostr_directory::DirectoryCache;
use nostr_directory::display_name_for_profile;

/// Once-only marker for the open/upgrade backfill that derives
/// `account_groups.self_membership` from current engine state for rows that
/// predate migration 0018 (where every row defaulted to `'member'`).
const SELF_MEMBERSHIP_BACKFILL_MARKER: &str = "self-membership-backfill-v1";
/// Once-only marker for the open/upgrade backfill that writes
/// `direct_conversation_members` from live rosters for Direct groups that
/// predate migration 0050.
const DIRECT_CONVERSATION_MEMBERS_BACKFILL_MARKER: &str = "direct-conversation-members-backfill-v1";
/// Invalidation reason for a sent app event that will never reach anyone,
/// whether it was refused at send time or its group turned terminal while the
/// engine still held it. The derived-state SQL keys the app-facing `Failed`
/// delivery state off this exact literal, so both producers must share it —
/// which is why storage owns the definition and this is a re-export rather than
/// a second copy of the string.
pub(crate) use storage_sqlite::LOCAL_PUBLISH_FAILED_REASON;
const APP_CACHE_DB_FILE: &str = "app-cache.sqlite3";
const SHARED_DB_FILE: &str = "shared.sqlite3";
const SESSION_DB_FILE: &str = "session.sqlite";
const KEY_PACKAGE_DIR: &str = "key-packages";
const SDK_FIRST_SYNC_WAIT: Duration = Duration::from_millis(750);
const SDK_DRAIN_WAIT: Duration = Duration::from_millis(250);
const APP_RUNTIME_ACCOUNT_READY_WAIT: Duration = Duration::from_secs(45);
/// Local worker operations include SQLite's bounded busy retry but no relay or
/// blob transfer. A missing response beyond this point indicates a wedged
/// worker, not ordinary storage contention.
const APP_RUNTIME_LOCAL_WORKER_RESPONSE_WAIT: Duration = Duration::from_secs(10);
/// Default deadline for worker commands that may sign, publish, or perform a
/// bounded relay exchange.
const APP_RUNTIME_WORKER_RESPONSE_WAIT: Duration = Duration::from_secs(2 * 60);
/// Legacy media commands have a 15-minute transfer cap; leave one minute for
/// queueing, projection, and response delivery. File uploads wait for their
/// size-bounded endpoint attempts instead of using this outer deadline.
const APP_RUNTIME_LONG_WORKER_RESPONSE_WAIT: Duration = Duration::from_secs(16 * 60);
/// Cap for advisory account-setup steps (directory discovery/refresh): their
/// results are best-effort, so a slow indexer must not stall login.
pub(crate) const ACCOUNT_SETUP_ADVISORY_WAIT: Duration = Duration::from_secs(10);
const APP_RUNTIME_ACCOUNT_SHUTDOWN_WAIT: Duration = Duration::from_secs(5);
/// How long runtime shutdown leaves the Welcome waves in flight to finish,
/// counted from the moment shutdown begins (mdk#3466 L3). Without a
/// background task iOS gives a backgrounded app about five seconds, and the
/// account worker is aborted after `APP_RUNTIME_ACCOUNT_SHUTDOWN_WAIT`. A
/// healthy relay answers a Welcome within a round trip; a slower one's
/// Welcome stays owed, and the next start's retry sends it.
const WELCOME_WAVE_SHUTDOWN_WAIT: Duration = Duration::from_secs(2);
const APP_RUNTIME_RELAY_REBUILD_LOOKBACK: Duration = Duration::from_secs(120);
/// Maximum amount the persisted transport cursor may run ahead of local
/// wall-clock. The cursor is advanced from the inbound message timestamp, which
/// is the sender-controlled Nostr `created_at` of the outer kind-445 event and
/// is never validated upstream. Clamping the advance to `now + skew` bounds how
/// far a malicious or buggy far-future `created_at` can move the subscription
/// `since` filter, preventing an account from silently halting message
/// reception (mdk#182). The margin tolerates benign sender clock skew.
const TRANSPORT_CURSOR_MAX_FUTURE_SKEW: Duration = Duration::from_secs(5 * 60);
/// Clock-skew allowance below an anchor time from which a REQ requests group
/// history: the Welcome that installed a joined copy, for its post-join
/// maintenance REQ, or the moment a route was replaced, for that retained
/// route's REQ. See [`history_floor`].
///
/// Events carry their sender's clock in `created_at`, while the anchor carries
/// the inviter's clock (the Welcome) or this device's (the switch). The
/// allowance absorbs the disagreement, and the seconds between an Add commit's
/// wrap and its Welcome's. The directions cost differently. A floor too high
/// can miss a commit made after the Welcome, and the joining member's first
/// self-update then forks from the group until the epoch gap is acquired. A
/// floor too low only re-requests history the member cannot open or already
/// holds: once per join, and on every activation for a retained route.
///
/// So the allowance leans wide. Fifteen minutes is the future-dated-event
/// limit relays commonly enforce, so an inviter whose Add commit a relay
/// accepted cannot run fast enough to put the floor after the commits that
/// followed it. It also tolerates committers three times further behind than
/// the stack's five-minute sender-clock tolerance
/// ([`TRANSPORT_CURSOR_MAX_FUTURE_SKEW`]). The cost is at most fifteen minutes
/// of history before each anchor. Anything a floor still misses inside the
/// retained-inventory window stays within reach of the comparison, which
/// covers current and retained routes alike.
const HISTORY_FLOOR_CLOCK_SKEW_ALLOWANCE: Duration = Duration::from_secs(15 * 60);
const ACCOUNT_WORKER_RECONNECT_BASE_DELAY: Duration = Duration::from_secs(2);
const ACCOUNT_WORKER_RECONNECT_MAX_DELAY: Duration = Duration::from_secs(60);
const ACCOUNT_WORKER_RECONNECT_JITTER_MAX_MS: u64 = 500;
const APP_RUNTIME_SUBSCRIPTION_BUFFER: usize = 1024;
pub(crate) const MAX_SEEN_EVENT_IDS: usize = 16_384;
type AppRuntime = AccountDeviceRuntime<
    MarmotRelayPlaneAccountAdapter,
    AppTransportRouting,
    AppKeyPackagePublisher,
>;

#[cfg(test)]
type InventorySnapshotHook = Arc<dyn Fn() + Send + Sync>;

/// One account's encrypted media store over its SQLCipher catalog.
pub(crate) type AccountMediaStore = media_store::MediaStore<storage_sqlite::SqliteMediaCatalog>;

fn media_close_key(label: &str) -> String {
    format!("media/{label}")
}

#[derive(Clone)]
struct Nip46Adoption {
    owner: std::sync::Weak<()>,
    user: nostr::prelude::PublicKey,
    session: Nip46Session,
    completed: tokio::sync::watch::Receiver<bool>,
}

impl Nip46Adoption {
    fn finished(&self) -> bool {
        *self.completed.borrow() || self.completed.has_changed().is_err()
    }
}

#[derive(Default)]
pub(crate) struct Nip46Adoptions {
    closed: bool,
    active: Vec<Nip46Adoption>,
    removing: HashMap<String, usize>,
}

#[derive(Clone)]
pub struct MarmotApp {
    pub(crate) inner: Arc<MarmotAppInner>,
}

impl MarmotApp {
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn inner_mut(&mut self) -> &mut MarmotAppInner {
        Arc::make_mut(&mut self.inner)
    }

    /// Send ratchet trees by reference above `bytes`, so a test reaches an
    /// external tree without a 1 MiB Welcome.
    #[cfg(test)]
    pub(crate) fn with_ratchet_tree_inline_threshold_for_test(mut self, bytes: usize) -> Self {
        self.inner_mut().test_ratchet_tree_inline_threshold_bytes = Some(bytes);
        self
    }

    /// The serialized Welcome size above which an invite whose invitees all
    /// support `0xf2e1` sends its ratchet tree by reference.
    pub(crate) fn ratchet_tree_inline_threshold_bytes(&self) -> usize {
        #[cfg(test)]
        if let Some(bytes) = self.inner.test_ratchet_tree_inline_threshold_bytes {
            return bytes;
        }
        cgka_traits::ratchet_tree_reference::RATCHET_TREE_INLINE_THRESHOLD_BYTES
    }
}

const _: () = assert!(std::mem::size_of::<MarmotApp>() == std::mem::size_of::<usize>());

type AccountStorages = HashMap<String, SqliteAccountStorage>;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct TimelineReadRevision {
    prune: u64,
    lineage: u64,
}

struct TimelineReadPolicy {
    block_commit: Arc<tokio::sync::Mutex<()>>,
    prune_commit: RwLock<()>,
    prune_done: tokio::sync::Notify,
    revision: tokio::sync::watch::Sender<TimelineReadRevision>,
}

impl Default for TimelineReadPolicy {
    fn default() -> Self {
        Self {
            block_commit: Default::default(),
            prune_commit: Default::default(),
            prune_done: Default::default(),
            revision: tokio::sync::watch::Sender::new(TimelineReadRevision::default()),
        }
    }
}

impl TimelineReadPolicy {
    fn revision(&self) -> TimelineReadRevision {
        *self.revision.borrow()
    }

    fn subscribe(&self) -> tokio::sync::watch::Receiver<TimelineReadRevision> {
        self.revision.subscribe()
    }

    fn pin_before_pruning(&self) -> std::sync::RwLockReadGuard<'_, ()> {
        self.prune_commit
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    async fn pin_for_publication(&self) -> std::sync::RwLockReadGuard<'_, ()> {
        loop {
            let done = self.prune_done.notified();
            match self.prune_commit.try_read() {
                Ok(guard) => return guard,
                Err(std::sync::TryLockError::Poisoned(poisoned)) => return poisoned.into_inner(),
                Err(std::sync::TryLockError::WouldBlock) => {}
            }
            done.await;
        }
    }

    fn commit_timeline_change<T>(&self, apply: impl FnOnce() -> T) -> T {
        struct WakeOnDrop<'a>(&'a tokio::sync::Notify);
        impl Drop for WakeOnDrop<'_> {
            fn drop(&mut self) {
                self.0.notify_waiters();
            }
        }

        // Drop the lock before waking publishers, even on an error.
        let _wake = WakeOnDrop(&self.prune_done);
        let _commit = self
            .prune_commit
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        apply()
    }
}

type AcknowledgedRelayListHeads = Arc<Mutex<HashMap<(String, u64), (u64, String)>>>;

#[derive(Clone)]
struct OpenSharedStorage {
    root: Arc<Path>,
    storage: SqliteSharedStorage,
}

#[derive(Clone)]
pub(crate) struct MarmotAppInner {
    pub(crate) block_list_locks: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    /// Per-account serialization lane shared by native relay-list setters,
    /// bootstrap relay-list publication, and consent-gated relay repairs from
    /// validation through relay acknowledgement and local directory cache
    /// persistence.
    pub(crate) relay_list_edit_locks: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    /// Latest relay-acknowledged `(created_at, event_id)` per `(account_id_hex,
    /// list_kind)` tracked independently of local directory persistence so a
    /// stale repair never overwrites an acknowledged manual list edit even if
    /// `remember_directory_relay_lists` fails.
    pub(crate) acknowledged_relay_list_heads: AcknowledgedRelayListHeads,
    timeline_read_policies: Arc<Mutex<HashMap<String, Arc<TimelineReadPolicy>>>>,
    pub(crate) moderation_reports: Arc<moderation_reports::ModerationReportState>,
    pub(crate) block_list_updates: Arc<tokio::sync::watch::Sender<HashMap<Vec<u8>, u64>>>,
    /// The Welcome waves whose relay tasks run, across this app's clients:
    /// runtime shutdown keeps the relay plane up for them (mdk#3466 L3).
    pub(crate) welcome_waves_in_flight: client::welcome_waves::WelcomeWavesInFlight,
    #[cfg(test)]
    pub(crate) notification_dispatches: Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(test)]
    pub(crate) recovery_runner_paused_idle:
        tokio::sync::watch::Sender<client::history_recovery::recovery_runner::PausedIdle>,
    pub(crate) root: PathBuf,
    /// Present for exclusive-root entry points. Every clone shares this cell,
    /// so the root remains exclusively owned until all database-capable app and
    /// runtime handles have been released — or until [`MarmotApp::close_storage`]
    /// takes the lease out, which is the only way to release it early. The
    /// lease is an advisory lock on a file *inside the Marmot root*, so on iOS
    /// it counts against the same App Group suspension rule as the databases
    /// (see [`MarmotApp::close_storage`]).
    pub(crate) root_runtime_lease: Arc<Mutex<Option<MarmotRootRuntimeLease>>>,
    /// Account setup and signer handoff share one guard across runtime handles.
    pub(crate) onboarding_transactions:
        Arc<Mutex<HashMap<String, std::sync::Weak<tokio::sync::Mutex<()>>>>>,
    /// Bound blocking wipes per app without making one account wait behind another.
    pub(crate) forget_slots: Arc<tokio::sync::Semaphore>,
    /// Latched as soon as [`MarmotApp::close_storage`] starts. Every database
    /// accessor checks it so a late call cannot silently reopen a database
    /// while terminal close is in progress or after it completes.
    pub(crate) storage_closed: Arc<AtomicBool>,
    /// Published only after every database close has been attempted and the
    /// root lease has been released. This is the host-facing completion fact;
    /// `storage_closed` above is the earlier admission latch.
    pub(crate) storage_close_completed: Arc<AtomicBool>,
    /// Admission control that makes the close *atomic* rather than merely
    /// latched: database opens hold the read side across create-and-publish,
    /// [`MarmotApp::close_storage`] holds the write side across its whole teardown.
    /// See [`MarmotApp::begin_storage_open`].
    pub(crate) storage_lifecycle: Arc<RwLock<()>>,
    /// What [`MarmotApp::close_storage`] closes: every resource in the root that
    /// can hold a file lock, registered when it opens under
    /// `storage_lifecycle`. The handle caches below only serve lookups.
    pub(crate) root_closers: root_closers::RootClosers,
    pub(crate) audit_export_lifecycle: audit_export_lifecycle::AuditExportLifecycle,
    pub(crate) relay_urls: Vec<String>,
    pub(crate) account_home: AccountHome,
    pub(crate) relay_plane: MarmotRelayPlane,
    /// Each relay's NIP-11 caps for the history sweep; see [`MarmotApp::relay_caps`].
    pub(crate) relay_caps: relay_caps::RelayCapsCache,
    /// See [`MarmotApp::with_unvouched_relay_replies_for_test`].
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) unvouched_relay_replies: bool,
    /// See [`MarmotApp::with_session_clock_for_test`].
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) test_session_clock: Option<crate::test_support::ManualSessionClock>,
    pub(crate) config: MarmotAppConfig,
    pub(crate) account_storages: Arc<Mutex<AccountStorages>>,
    /// Per account, when an open of its database last applied a migration;
    /// see [`MarmotApp::account_open_progress`].
    pub(crate) account_open_progress: Arc<Mutex<HashMap<String, Arc<AccountOpenProgress>>>>,
    /// One encrypted media store per account (mdk#2314), over that account's
    /// cached storage handle. Its in-flight set and sweep cursor are per
    /// instance, so every caller shares this one.
    pub(crate) account_media_stores: Arc<Mutex<HashMap<String, AccountMediaStore>>>,
    /// What this process's legacy attachment migration batches saw, per
    /// account (mdk#2314 step 6). Dropped with the account's media store.
    pub(crate) legacy_media_migrations:
        Arc<Mutex<HashMap<String, media::legacy_migration::SharedLegacyMigration>>>,
    /// Closers for handles outside the storage caches; `close_storage` runs
    /// them all.
    pub(crate) close_registry: Arc<close_registry::CloseRegistry>,
    pub(crate) account_session_owners: Arc<Mutex<HashSet<String>>>,
    pub(crate) directory_caches: Arc<Mutex<HashMap<String, DirectoryCache>>>,
    /// What the directory keeps between calls; [`MarmotApp::directory`] shares it
    /// with every service it builds.
    pub(crate) directory_state: nostr_directory::DirectoryState,
    #[cfg(test)]
    pub(crate) directory_test_clock: Option<Arc<std::sync::atomic::AtomicU64>>,
    /// Maps tokio's (pausable) clock onto Unix ms for chat-list reads, so a
    /// test advances mute expiry and window wake-ups together.
    #[cfg(test)]
    pub(crate) chat_list_virtual_clock: Option<(i64, tokio::time::Instant)>,
    #[cfg(test)]
    pub(crate) directory_cache_open_count: Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(test)]
    pub(crate) directory_handle_acquire_count: Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(test)]
    pub(crate) local_open_gates: local_open_test_gate::LocalOpenGates,
    #[cfg(test)]
    pub(crate) contended_storage_closes: Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(test)]
    pub(crate) inventory_snapshot_between_reads: Arc<Mutex<Option<InventorySnapshotHook>>>,
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) test_relay_client: Option<Arc<dyn NostrRelayClient>>,
    #[cfg(test)]
    pub(crate) test_blossom_transport: Option<crate::media::BlossomHttpTransport>,
    #[cfg(test)]
    pub(crate) audit_v5_peel_slot: Option<(String, Arc<Mutex<client::audit_v5_probe::PeelSlot>>)>,
    /// Fail every client's durable unlink mark, as a full or read-only disk
    /// would. The runtime's own mark as it deactivates still lands.
    #[cfg(test)]
    pub(crate) test_fail_unlink_mark: Arc<AtomicBool>,
    #[cfg(test)]
    pub(crate) test_fail_runner_preparation: Arc<AtomicBool>,
    /// How long `sign_out_and_wipe` waits for its `leaving` commit, in
    /// place of about 30 seconds.
    #[cfg(test)]
    pub(crate) test_sign_out_leaving_wait: Arc<Mutex<Option<Duration>>>,
    #[cfg(test)]
    pub(crate) extra_supported_app_components: Vec<u16>,
    /// Dev/test-only: suppress attaching `AppRatchetTreeBlobUploader` when a
    /// `MarmotApp::with_relay*` test constructor leaves `new_group_media_endpoints`
    /// at White Noise's live public Blossom servers or the RFC 863 discard
    /// placeholder (`http://127.0.0.1:9`) instead of a local mock. Production
    /// entry points (`with_relays_and_account_home*`) and release builds always
    /// keep it false.
    pub(crate) suppress_live_blossom_ratchet_tree_uploads: bool,
    /// In place of
    /// [`cgka_traits::ratchet_tree_reference::RATCHET_TREE_INLINE_THRESHOLD_BYTES`],
    /// so a test reaches
    /// an external ratchet tree with a small group.
    #[cfg(test)]
    pub(crate) test_ratchet_tree_inline_threshold_bytes: Option<usize>,
    shared_storage: Arc<Mutex<Option<OpenSharedStorage>>>,
    pub(crate) presentation_signals: Arc<chat_presentation::signals::PresentationSignals>,
    /// Live KeyPackages of this app's accounts that their clients have not
    /// checked for new sign-ins yet (mdk#2628 3.2).
    pub(crate) sign_in_nudges: Arc<client::sign_ins::SignInNudges>,
    /// Bumped when stitched app `ReInit` continuity advances or resets so
    /// filtered runtime subscriptions avoid checking SQLite on unrelated traffic.
    pub(crate) reinit_lineage_generation: Arc<std::sync::atomic::AtomicU64>,
    /// Changes the account workers do not otherwise see that can make
    /// device-group maintenance owed: a sign-in nudge or a small-state edit
    /// (mdk#3265).
    pub(crate) device_group_wakes: Arc<client::worker_due::DeviceGroupWakes>,
    /// Each account's publish stop, by account id: set once its device group
    /// unlinked this device, and shared by every publisher
    /// [`MarmotApp::relay_client_for_account_id`] hands out for it (mdk#2628 D67).
    pub(crate) unlinked_publish_stops:
        Arc<Mutex<HashMap<String, unlinked_publish_gate::AccountPublishStop>>>,
    /// The accounts signing out through `sign_out_and_wipe` on this device,
    /// by account id, with how many sign-outs of each are running: their
    /// device group's removal of this device does not unlink it (mdk#2628
    /// D67).
    pub(crate) signing_out_accounts: Arc<Mutex<HashMap<String, usize>>>,
    pub(crate) account_state_ready: Arc<Mutex<HashSet<String>>>,
    pub(crate) chat_list_projection_warmed: Arc<Mutex<HashSet<String>>>,
    pub(crate) chat_list_projection_stale: Arc<Mutex<ChatListStaleness>>,
    pub(crate) audit_log_source: Arc<Mutex<AuditLogSource>>,
    pub(crate) audit_recorders: Arc<Mutex<HashMap<String, audit_log::AuditRecorderSlot>>>,
    pub(crate) product_analytics: marmot_observability::ProductRecorder,
    pub(crate) startup_diagnostics: startup_diagnostics::NativeStartupDiagnostics,
    pub(crate) external_signers: Arc<Mutex<HashMap<String, RegisteredExternalSigner>>>,
    pub(crate) nip46_owner: Arc<()>,
    pub(crate) nip46_sessions: Arc<Mutex<HashMap<String, Nip46Session>>>,
    pub(crate) nip46_adoptions: Arc<Mutex<Nip46Adoptions>>,
    pub(crate) public_indexer_copy_tasks: Arc<Mutex<PublicIndexerCopyTasks>>,
    /// In-memory view of the persisted per-kind authoring floors; see
    /// `sign_replaceable_identity_event`.
    pub(crate) replaceable_identity_created_at: Arc<Mutex<HashMap<(String, u64), u64>>>,
    /// Relay-list replication's pass backoff, in memory so every start reads
    /// back once. Its lock serializes every change to the replication record.
    pub(crate) relay_list_replication:
        Arc<Mutex<relay_list_replication::RelayListReplicationState>>,
    /// Per-account serialization for public sticker-pack/install mutations.
    /// The mutex values are lifecycle-only; protocol truth and pending intent
    /// remain in the account SQLCipher database.
    pub(crate) sticker_mutation_locks: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    pub(crate) emoji_set_mutation_locks: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    /// Process-wide cooldown and in-flight dedup state for opportunistic
    /// push-server `kind 10050` inbox relay lookups (#4668).
    pub(crate) push_server_relay_lookups: Arc<Mutex<client::push::PushServerRelayLookupRegistry>>,
    /// Cancelled for good when the runtime shuts down or storage closes:
    /// every running emoji set install stops and later ones are refused.
    pub(crate) emoji_install_stop: tokio_util::sync::CancellationToken,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppStatus {
    pub account: String,
    pub account_id_hex: String,
    pub transport: String,
    pub groups: Vec<AppGroupRecord>,
    pub seen_events: usize,
    pub group_count: usize,
    pub message_count: usize,
    pub projections: AppProjectionStatus,
    pub relay_lists: AccountRelayListStatus,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppProjectionStatus {
    pub account: AppDatabaseStatus,
    pub shared: AppDatabaseStatus,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppDatabaseStatus {
    pub path: String,
    pub exists: bool,
    pub encrypted: bool,
}

pub(crate) struct GeneratedAccountBootstrapPublication {
    pub status: AccountRelayListStatus,
    pub relay_and_follow_duration: Duration,
    pub default_profile_duration: Duration,
    pub indexer_copy: Option<PublicIndexerCopy>,
    /// The published profile, stamped with its signed kind-0 `created_at`.
    pub profile: UserProfileMetadata,
}

pub(crate) struct PublicIndexerCopy {
    relay_client: Arc<dyn NostrRelayClient>,
    account_id: MemberId,
    events: Vec<NostrTransportEvent>,
    indexers: Vec<TransportEndpoint>,
}

#[derive(Default)]
struct PublicIndexerCopyTasks {
    stopped: bool,
    by_account: HashMap<String, Vec<tokio::task::JoinHandle<()>>>,
}

impl PublicIndexerCopy {
    fn new(
        relay_client: Arc<dyn NostrRelayClient>,
        account_id: MemberId,
        events: Vec<NostrTransportEvent>,
        indexers: Vec<TransportEndpoint>,
    ) -> Option<Self> {
        (!events.is_empty() && !indexers.is_empty()).then_some(Self {
            relay_client,
            account_id,
            events,
            indexers,
        })
    }

    pub(crate) async fn run(self) {
        publish_public_indexer_copies(
            self.relay_client.as_ref(),
            &self.account_id,
            &self.events,
            &self.indexers,
        )
        .await;
    }
}

/// Background completion for an account's own replaceable records saved with a
/// one-acknowledgement quorum. Reaching the quorum aborts sends still in
/// flight, and a relay left unsent keeps serving the previous version to every
/// reader that queries it (mdk#2216). Each cancelled relay gets one bounded
/// send of the identical signed event after the save has already returned.
///
/// [`MarmotApp::publish_replaceable_event`] does this for a single record;
/// only a batch builds one itself.
pub(crate) struct QuorumCancelledDelivery {
    relay_client: Arc<dyn NostrRelayClient>,
    account_id: MemberId,
    requests: Vec<NostrEventPublishRequest>,
}

impl QuorumCancelledDelivery {
    pub(crate) fn new(relay_client: Arc<dyn NostrRelayClient>, account_id: MemberId) -> Self {
        Self {
            relay_client,
            account_id,
            requests: Vec::new(),
        }
    }

    /// Queue `event` for every attempted endpoint the quorum outcome neither
    /// accepted nor reported as failed. A reported failure already used the
    /// transport's own retries; only cancellation left a relay unattempted.
    pub(crate) fn add(
        &mut self,
        event: &NostrTransportEvent,
        attempted: &[TransportEndpoint],
        outcome: &transport_nostr_adapter::NostrPublishOutcome,
    ) {
        // Re-signing would create a different event, not complete this one.
        if event.sig.is_none() {
            debug_assert!(false, "quorum completion requires a pre-signed event");
            return;
        }
        let mut settled = outcome
            .accepted
            .iter()
            .map(|receipt| transport_nostr::canonical_relay(receipt.endpoint.as_str()))
            .chain(
                outcome
                    .failed
                    .iter()
                    .map(|failure| transport_nostr::canonical_relay(failure.endpoint.as_str())),
            )
            .collect::<HashSet<_>>();
        for endpoint in attempted {
            if settled.insert(transport_nostr::canonical_relay(endpoint.as_str())) {
                self.requests.push(NostrEventPublishRequest {
                    endpoints: vec![endpoint.clone()],
                    event: event.clone(),
                    required_acks: 1,
                });
            }
        }
    }

    async fn run(self) {
        let outcomes = self
            .relay_client
            .publish_events_for_account(&self.account_id, &self.requests)
            .await;
        let delivered = outcomes
            .iter()
            .filter(|outcome| {
                outcome
                    .as_ref()
                    .is_ok_and(|outcome| !outcome.accepted.is_empty())
            })
            .count();
        let undelivered = self.requests.len().saturating_sub(delivered);
        if undelivered == 0 {
            tracing::debug!(
                target: "marmot_app",
                method = "complete_quorum_cancelled_delivery",
                delivered,
                "replaceable identity records reached quorum-cancelled relays"
            );
        } else {
            tracing::warn!(
                target: "marmot_app",
                method = "complete_quorum_cancelled_delivery",
                delivered,
                undelivered,
                "replaceable identity records did not reach every quorum-cancelled relay"
            );
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountRelayListBootstrap {
    pub default_relays: Vec<TransportEndpoint>,
    pub bootstrap_relays: Vec<TransportEndpoint>,
    /// Publication-only copies of public directory records. Never advertised
    /// as NIP-65 write relays or used for KeyPackage publication.
    pub indexer_relays: Vec<TransportEndpoint>,
    /// Relays declared in the kind-10050 inbox list. Empty declares
    /// `default_relays`, so one list still serves both kinds.
    pub inbox_relays: Vec<TransportEndpoint>,
}

impl AccountRelayListBootstrap {
    pub fn new(
        default_relays: Vec<TransportEndpoint>,
        bootstrap_relays: Vec<TransportEndpoint>,
    ) -> Self {
        let bootstrap_relays = if bootstrap_relays.is_empty() {
            default_relays.clone()
        } else {
            bootstrap_relays
        };
        Self {
            default_relays,
            bootstrap_relays,
            indexer_relays: Vec::new(),
            inbox_relays: Vec::new(),
        }
    }

    pub fn with_indexer_relays(mut self, indexer_relays: Vec<TransportEndpoint>) -> Self {
        self.indexer_relays = indexer_relays;
        self
    }

    pub fn with_inbox_relays(mut self, inbox_relays: Vec<TransportEndpoint>) -> Self {
        self.inbox_relays = inbox_relays;
        self
    }

    /// The relays a published kind-10050 inbox list declares.
    pub fn inbox_declaration(&self) -> &[TransportEndpoint] {
        if self.inbox_relays.is_empty() {
            &self.default_relays
        } else {
            &self.inbox_relays
        }
    }

    fn declared_relays(&self, list_kind: NostrAccountRelayListKind) -> Vec<TransportEndpoint> {
        match list_kind {
            NostrAccountRelayListKind::Nip65 => self.default_relays.clone(),
            NostrAccountRelayListKind::Inbox => self.inbox_declaration().to_vec(),
        }
    }

    fn published_nip65(
        &self,
        event: &NostrTransportEvent,
        directional: Option<&NostrNip65RelaySet>,
    ) -> AccountRelayListState {
        let (reads, writes) = match directional {
            Some(set) => (&set.read_relays, &set.write_relays),
            None => (&self.default_relays, &self.default_relays),
        };
        let write_relays = endpoint_strings(writes);
        AccountRelayListState {
            kind: KIND_NIP65_RELAY_LIST,
            created_at: event.created_at,
            relays: write_relays.clone(),
            read_relays: endpoint_strings(reads),
            write_relays,
            ..AccountRelayListState::empty_for_kind(KIND_NIP65_RELAY_LIST)
        }
        .with_event_metadata(event)
    }

    fn published_inbox(&self, event: &NostrTransportEvent) -> AccountRelayListState {
        AccountRelayListState {
            kind: KIND_MARMOT_INBOX_RELAY_LIST,
            created_at: event.created_at,
            relays: endpoint_strings(self.inbox_declaration()),
            ..AccountRelayListState::empty_for_kind(KIND_MARMOT_INBOX_RELAY_LIST)
        }
        .with_event_metadata(event)
    }
}

fn endpoint_strings(endpoints: &[TransportEndpoint]) -> Vec<String> {
    endpoints
        .iter()
        .map(|endpoint| endpoint.0.clone())
        .collect()
}

fn transport_endpoints(urls: &[String]) -> Vec<TransportEndpoint> {
    urls.iter().cloned().map(TransportEndpoint).collect()
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncSummary {
    pub joined_groups: Vec<GroupId>,
    pub messages: Vec<ReceivedMessage>,
    pub events: Vec<GroupEvent>,
    pub projection_updates: Vec<AppProjectionUpdate>,
    /// Groups whose epoch-gap backfill has been armed repeatedly without the
    /// device catching up. Surfaced as [`MarmotAppEvent::EpochStallEscalated`].
    pub epoch_stall_escalations: Vec<EpochStallEscalation>,
}

impl SyncSummary {
    /// Fold another summary's contents into this one. Used to combine the
    /// relay-delivery sync with the no-inbound engine-event drain so a single
    /// `sync()` returns all surfaced events together (mdk#426).
    pub fn merge(&mut self, other: SyncSummary) {
        self.joined_groups.extend(other.joined_groups);
        self.messages.extend(other.messages);
        self.events.extend(other.events);
        self.projection_updates.extend(other.projection_updates);
        self.epoch_stall_escalations
            .extend(other.epoch_stall_escalations);
    }
}

/// A sync failure together with the prefix that was already durably applied.
///
/// Catch-up processes deliveries incrementally, so a later transport, engine,
/// or projection error cannot roll back earlier deliveries. Callers of
/// [`MarmotApp::sync_account`] must report or otherwise consume
/// `partial_summary`; dropping it would hide durable progress until the host
/// takes a fresh storage snapshot.
#[derive(Debug, thiserror::Error)]
#[error("{source}")]
pub struct SyncFailure {
    pub partial_summary: SyncSummary,
    #[source]
    pub source: AppError,
}

impl SyncFailure {
    pub fn new(partial_summary: SyncSummary, source: AppError) -> Self {
        Self {
            partial_summary,
            source,
        }
    }
}

impl From<AppError> for SyncFailure {
    fn from(source: AppError) -> Self {
        Self::new(SyncSummary::default(), source)
    }
}

/// Internal sync failure that retains the bounded telemetry classification.
///
/// The sidecar is deliberately separate from [`SyncFailure`] so the public
/// two-field struct remains constructible by downstream callers.
#[derive(Debug)]
pub(crate) struct ClassifiedSyncFailure {
    pub(crate) partial_summary: Box<SyncSummary>,
    pub(crate) source: AppError,
    classification: marmot_observability::SyncFailureClassification,
}

impl ClassifiedSyncFailure {
    pub(crate) fn at_stage(
        partial_summary: SyncSummary,
        source: AppError,
        failure_stage: marmot_observability::SyncFailureStage,
    ) -> Self {
        let error_class = source.sync_error_class();
        Self {
            partial_summary: Box::new(partial_summary),
            source,
            classification: marmot_observability::SyncFailureClassification::new(
                failure_stage,
                error_class,
            ),
        }
    }

    pub(crate) const fn classification(&self) -> marmot_observability::SyncFailureClassification {
        self.classification
    }
}

impl From<ClassifiedSyncFailure> for SyncFailure {
    fn from(failure: ClassifiedSyncFailure) -> Self {
        Self {
            partial_summary: *failure.partial_summary,
            source: failure.source,
        }
    }
}

/// A group that full-history replay is not repairing: it armed `arms` epoch-gap
/// backfills in one run with no sign in between that the device caught up, and
/// it is still sitting at `stalled_epoch`.
///
/// "No sign it caught up" is the honest strength of the claim. The runtime never
/// decrypts the traffic that would reveal a group's live epoch, so it infers the
/// stall from what it can see, and an advance it does not observe reads the same
/// as no advance at all. Surface this as a strong hint, not a verdict.
///
/// Reported once per unrecovered run so the application can say "this group
/// cannot catch up; re-syncing is recommended" and offer the stronger repair —
/// rotating this device's key package and re-activating transport over full
/// history. MDK deliberately does not rotate keys on its own: that publishes new
/// key material and is the app's decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochStallEscalation {
    pub group_id: GroupId,
    /// The device's group epoch when the escalating backfill was armed.
    pub stalled_epoch: u64,
    /// Backfills armed in this unrecovered run, including the escalating one.
    pub arms: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceivedMessage {
    pub authority: Option<cgka_traits::app_event::AppMessageAuthority>,
    pub message_id_hex: String,
    pub source_message_id_hex: String,
    pub sender: String,
    pub sender_display_name: Option<String>,
    pub group_id: GroupId,
    pub source_epoch: u64,
    /// Retention decision pinned from this message's authenticated MLS source
    /// epoch. `None` means the historical policy was not recoverable and is
    /// intentionally retained rather than evaluated against live group state.
    pub retention: Option<AppMessageRetentionDecision>,
    /// Displayed text for the inner app event (its `content`).
    pub plaintext: String,
    /// Nostr `kind` of the inner Marmot app event.
    pub kind: u64,
    /// Nostr `tags` of the inner Marmot app event.
    pub tags: Vec<Vec<String>>,
    /// Sender-authenticated inner app-event timestamp (seconds since epoch).
    /// Clients should sort the timeline by this value so chronology reflects
    /// send time, not delivery time. It is intentionally not clamped.
    pub recorded_at: u64,
    /// Local wall-clock time when this device observed the delivery.
    pub received_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppProjectionUpdate {
    pub group_id_hex: String,
    pub timeline_messages: Vec<TimelineMessageRecord>,
    #[serde(default)]
    pub timeline_changes: Vec<TimelineMessageChange>,
    pub chat_list_row: Option<ChatListRow>,
    #[serde(default)]
    pub chat_list_trigger: ChatListUpdateTrigger,
}

/// Records `event_id` as seen, using the caller-held `seen` set for O(1)
/// duplicate detection. The ordered `seen_events` Vec is kept only for pruning;
/// when pruning drops the oldest ids it removes them from `seen` incrementally
/// so the two stay in sync without rebuilding the set.
fn remember_seen_event(
    seen: &mut HashSet<String>,
    state: &mut AccountState,
    event_id: String,
) -> bool {
    if seen.insert(event_id.clone()) {
        state.seen_events.push(event_id);
        for pruned in prune_seen_events(&mut state.seen_events) {
            seen.remove(&pruned);
        }
        true
    } else {
        false
    }
}

pub(crate) fn prune_seen_events(seen_events: &mut Vec<String>) -> std::vec::Drain<'_, String> {
    let overflow = seen_events.len().saturating_sub(MAX_SEEN_EVENT_IDS);
    seen_events.drain(0..overflow)
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppMessageRecord {
    /// Authenticated source-state evidence. Legacy and unresolved rows remain
    /// `None`; recovery must never infer this from current group policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<cgka_traits::app_event::AppMessageAuthority>,
    pub message_id_hex: String,
    pub direction: String,
    pub group_id_hex: String,
    pub sender: String,
    pub plaintext: String,
    /// Nostr `kind` of the inner Marmot app event (9 chat, 7 reaction, …).
    pub kind: u64,
    /// Nostr `tags` of the inner Marmot app event.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<Vec<String>>,
    #[serde(default)]
    pub source_epoch: Option<u64>,
    /// Durable source-epoch retention decision. Legacy rows are `None` and are
    /// never destructively interpreted using the current group component.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention: Option<AppMessageRetentionDecision>,
    /// Sender-authenticated inner app-event timestamp. Synthesized rows without
    /// an inner event use their local observation time.
    pub recorded_at: u64,
    /// Local wall-clock time when this device observed or created the row.
    pub received_at: u64,
    /// Insertion position in this account-device database. Pass it to
    /// [`MarmotApp::messages_after_insert_order`] to resume after this row.
    /// Also the local tiebreaker in the timestamp-based replay cursor (#630).
    #[serde(default)]
    pub insert_order: i64,
    /// True when convergence retained this raw row only as an invalidated
    /// losing-branch tombstone.
    #[serde(default)]
    pub invalidated: bool,
    /// Whether this admin deletion or dismissal label carried an authenticated
    /// source-state moderation grant when it was recorded.
    #[serde(default)]
    pub moderation_grant: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AppMessageQuery {
    pub group_id_hex: Option<String>,
    /// Restrict to these inner app-event kinds (e.g. an app-defined custom
    /// kind). `None` or an empty list applies no kind constraint.
    pub kinds: Option<Vec<u64>>,
    pub limit: Option<usize>,
}

/// A confirmed change of yours that some group relays have not accepted yet
/// (mdk#2255), or that a group relay refused (mdk#2333). Members who read only
/// those relays may not have it, so they may not follow the group. MDK keeps
/// retrying owed relays with the exact event; a refusal is final. The change
/// named is the oldest one a relay refused, if the user has not acknowledged
/// that refusal, or else the oldest one still owed. Reported at once; group
/// changes fail at once on a refusal, and on an owed relay only once `since`
/// is two minutes old. A newer change can be owed to other relays as well.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GroupCommitDelivery {
    /// Relays that have not accepted the change yet.
    pub owed_relay_urls: Vec<String>,
    /// Relays that refused the change for good, until the user acknowledges
    /// it (mdk#2333). MDK will not deliver the change there; members who read
    /// only those relays may not have it. A refusal never says the relay
    /// lacks the change.
    #[serde(default)]
    pub refused_relays: Vec<GroupCommitRefusedRelay>,
    /// Relays the change was published to.
    pub relay_count: u32,
    /// When the first relay accepted the change, in Unix seconds.
    pub since: u64,
}

/// A group relay that refused a confirmed change for good (mdk#2333).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GroupCommitRefusedRelay {
    pub relay_url: String,
    pub cause: GroupCommitRefusalCause,
}

/// Why a group relay refused a change for good.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupCommitRefusalCause {
    /// Too large for the relay: its own size answer, its known limit, or the
    /// 64 KiB commit floor at a relay whose limit is unknown. `size_class` is
    /// absent when unknown, as after an earlier attempt that may have reached
    /// the relay.
    TooLarge {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        size_class: Option<EventSizeClass>,
    },
    /// Any other final answer from the relay.
    Rejected,
}

impl From<cgka_traits::CommitRefusalCause> for GroupCommitRefusalCause {
    fn from(cause: cgka_traits::CommitRefusalCause) -> Self {
        match cause {
            cgka_traits::CommitRefusalCause::TooLarge { size_class } => {
                Self::TooLarge { size_class }
            }
            cgka_traits::CommitRefusalCause::Rejected => Self::Rejected,
        }
    }
}

/// A group change of yours that was not applied (mdk#2332). Its caller got an
/// unresolved answer, and the commit was then rolled back: no relay received
/// it, none would take it, or every relay refused it. Nothing was sent to
/// members, and MDK does not send it again; ask again to make the change. A
/// record stays until you acknowledge it by `commit_id_hex` or the group's
/// local state is removed. Another change confirming does not clear it, and
/// it is kept across restarts, so a host that missed the event finds it here.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GroupChangeNotDelivered {
    pub group_id_hex: String,
    /// The rolled-back commit, which [acknowledging] names.
    ///
    /// [acknowledging]: crate::MarmotAppRuntime::acknowledge_change_not_delivered
    pub commit_id_hex: String,
    pub origin: GroupChangeOrigin,
    /// Stable name of the change's kind, such as `remove_members` or
    /// `update_group_data`.
    pub intent_kind: String,
    /// Stable name of why: `not_delivered` (no relay received it),
    /// `event_too_large` (it fits none of the group's relays) or `refused`
    /// (every relay refused it for another reason).
    pub reason: String,
    /// When it was rolled back, in Unix seconds.
    pub at: u64,
}

/// Which call made a change that was not applied (mdk#2332).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum GroupChangeOrigin {
    /// A group change call that answered `CompletionUnknown`. Its commit is
    /// named only by `commit_id_hex`.
    Direct,
    /// A change that was queued: the id `QueuedIntentRefused` names.
    QueuedIntent { intent_id_hex: String },
}

impl From<cgka_traits::storage::ChangeNotDelivered> for GroupChangeNotDelivered {
    fn from(record: cgka_traits::storage::ChangeNotDelivered) -> Self {
        Self {
            group_id_hex: hex::encode(record.group_id.as_slice()),
            commit_id_hex: hex::encode(record.commit_id.as_slice()),
            origin: record.origin.into(),
            intent_kind: record.intent_kind,
            reason: record.reason,
            at: record.at_ms / 1_000,
        }
    }
}

impl From<cgka_traits::storage::ChangeOrigin> for GroupChangeOrigin {
    fn from(origin: cgka_traits::storage::ChangeOrigin) -> Self {
        match origin {
            cgka_traits::storage::ChangeOrigin::Direct => Self::Direct,
            cgka_traits::storage::ChangeOrigin::QueuedIntent { intent_id } => Self::QueuedIntent {
                intent_id_hex: hex::encode(intent_id.as_slice()),
            },
        }
    }
}

/// The group's own commit that has not confirmed yet (mdk#2332). While it is
/// pending, group changes fail with [`AppError::GroupCommitPending`]: the
/// group cannot take a second commit until this one confirms or is given
/// up. MDK keeps sending it. It ends by confirming, which needs no signal,
/// or by being given up, which a [`GroupChangeNotDelivered`] record reports
/// for a change of yours. Poll while showing it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GroupPendingCommit {
    /// The commit, which a not-delivered record names if it is given up.
    pub commit_id_hex: String,
    /// The change that made it, when it was yours; absent for a commit MDK
    /// made on its own, such as a scheduled self-update.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<GroupChangeOrigin>,
    /// Stable name of the change's kind, such as `update_group_data`, when
    /// known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent_kind: Option<String>,
    /// When the first send attempt started, in Unix seconds; absent before
    /// any has.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_attempt_at: Option<u64>,
    pub state: GroupPendingCommitState,
    /// Relays that may hold the commit without having acknowledged it. While
    /// any does, MDK never gives the commit up: members may have seen it.
    pub unconfirmed_relay_urls: Vec<String>,
    /// Relays still owed the commit that it never reached.
    pub owed_relay_urls: Vec<String>,
    /// Each relay whose latest answer was final, and why. Such a relay can
    /// also be unconfirmed, from an earlier attempt.
    pub refused_relays: Vec<GroupCommitRefusedRelay>,
    /// Relays the commit was published to.
    pub relay_count: u32,
}

/// Where a pending commit stands (mdk#2332).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupPendingCommitState {
    /// MDK is still sending it: for its first ten minutes, and for as long
    /// as no relay may hold it while MDK waits to reach one.
    Sending,
    /// Ten minutes past its first attempt, some relay may hold it and none
    /// has acknowledged it. MDK keeps resending it, backing off to about
    /// hourly and reading it back from each such relay first, and never gives
    /// it up, since members may have seen it.
    Stuck,
}

impl From<marmot_session::PendingCommit> for GroupPendingCommit {
    fn from(commit: marmot_session::PendingCommit) -> Self {
        let urls = |endpoints: Vec<cgka_traits::TransportEndpoint>| {
            endpoints
                .into_iter()
                .map(|endpoint| endpoint.0)
                .collect::<Vec<_>>()
        };
        Self {
            commit_id_hex: hex::encode(commit.message_id.as_slice()),
            origin: commit.origin.map(GroupChangeOrigin::from),
            intent_kind: commit.intent_kind,
            first_attempt_at: commit.first_attempt_at.map(|at| at.0),
            state: match commit.state {
                marmot_session::PendingCommitState::Sending => GroupPendingCommitState::Sending,
                marmot_session::PendingCommitState::Stuck => GroupPendingCommitState::Stuck,
            },
            unconfirmed_relay_urls: urls(commit.unconfirmed_endpoints),
            owed_relay_urls: urls(commit.owed_endpoints),
            refused_relays: commit
                .refused_endpoints
                .into_iter()
                .map(|refused| GroupCommitRefusedRelay {
                    relay_url: refused.endpoint.0,
                    cause: refused.cause.into(),
                })
                .collect(),
            relay_count: u32::try_from(commit.endpoint_count).unwrap_or(u32::MAX),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SendSummary {
    pub published: usize,
    pub message_ids: Vec<String>,
    /// Whether the accepted send reached the transport, is retained in the
    /// group's durable queue, or has unknown transport completion while the
    /// exact event remains frozen. Callers never infer these states from an
    /// empty `message_ids` list (mdk#1177, mdk#1577).
    pub accept_disposition: cgka_traits::SendAcceptDisposition,
    pub maintenance_disposition: cgka_traits::SendMaintenanceDisposition,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MaintenanceRunSummary {
    pub published: u32,
    pub message_ids: Vec<String>,
    pub deferred: u32,
    pub ambiguous_exposure: u32,
    pub failures: u32,
}

/// A Welcome still owed after a canonical create or confirmed Add (mdk#352).
/// Group state is already durable; pending does not prove whether the recipient
/// received the Welcome. Persisted so the repair
/// handle survives the call return and a restart; re-deliver it with
/// [`MarmotAppRuntime::redeliver_welcome`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingWelcomeDelivery {
    pub group_id_hex: String,
    /// The stored welcome's MLS message id — the key for re-delivery.
    pub message_id_hex: String,
    pub recipient_hex: String,
    pub recorded_at: u64,
    /// Coarse size refusal on the observed attempt, not delivery evidence.
    /// Legacy history may miss earlier exposure; absence means Unknown.
    pub size_class: Option<cgka_traits::EventSizeClass>,
}

/// What [`MarmotAppRuntime::discard_failed_send`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiscardFailedSendOutcome {
    /// The send is gone from this device: its timeline row, edits and media
    /// references. Nothing was published.
    Discarded,
    /// The group has a send the engine may still publish, and this message
    /// could be among them. Nothing changed; try again once the group's sends
    /// settle.
    StillSending,
    /// No failed own send has this id: it was delivered, is still pending, a
    /// peer's reaction confirmed it, or it is already gone. Nothing changed.
    NotFailedSend,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscardFailedSendResult {
    pub outcome: DiscardFailedSendOutcome,
    /// Ciphertext hashes of the discarded send's encrypted media, for purging
    /// a host's decrypted-media cache. Empty unless the send was discarded.
    pub media_ciphertext_sha256: Vec<String>,
    /// True when the send was discarded but secure WAL truncation remains
    /// pending. The next secure delete in this group retries it.
    pub erasure_pending: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SecureDeleteExpiredResult {
    /// Number of expired raw app-event rows securely scrubbed and pruned.
    pub pruned_messages: u64,
    /// Number of encrypted-media epoch-secret rows securely scrubbed and
    /// deleted after their final retained source-message reference expired.
    pub secrets_deleted: u64,
    /// Ciphertext hashes for encrypted-media attachments referenced by the
    /// pruned rows. Host apps can use these opaque blob ids to purge their own
    /// decrypted-media disk caches alongside the engine plaintext wipe. The
    /// list is sorted for deterministic output, but callers should treat it as
    /// an unordered purge set.
    pub media_ciphertext_sha256: Vec<String>,
    /// True when logical deletion committed but secure WAL truncation remains
    /// pending. A later retention pass will retry it.
    pub erasure_pending: bool,
}

impl From<SecurePruneAppEventsResult> for SecureDeleteExpiredResult {
    fn from(value: SecurePruneAppEventsResult) -> Self {
        Self {
            pruned_messages: value.pruned_messages as u64,
            secrets_deleted: value.pruned_media_epoch_secrets as u64,
            media_ciphertext_sha256: value.media_ciphertext_sha256,
            erasure_pending: value.erasure_pending,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetentionSweepStatus {
    NoExpiredMessages,
    Pruned,
    DeferredClockSkew,
    DeferredUnread,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetentionSweepGroupOutcome {
    pub group_id_hex: String,
    pub status: RetentionSweepStatus,
    pub pruned_messages: u64,
    pub secrets_deleted: u64,
    pub media_ciphertext_sha256: Vec<String>,
    /// Stable privacy-safe category such as `storage_busy`. Raw error text is
    /// intentionally never returned across the app boundary.
    pub failure_kind: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RetentionSweepReport {
    pub groups: Vec<RetentionSweepGroupOutcome>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupInviteDeclineResult {
    pub group: AppGroupRecord,
    pub summary: SendSummary,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountKeyPackageRecord {
    pub account_label: Option<String>,
    pub account_id_hex: String,
    /// Relay `d` tag / durable lifecycle slot when known. For a local bundle
    /// with no lifecycle or legacy metadata, this falls back to the
    /// KeyPackageRef hex so it remains stable and non-secret.
    pub key_package_id: String,
    pub key_package_ref_hex: String,
    pub key_package_event_id: String,
    pub published_at: u64,
    pub key_package_bytes: usize,
    pub source_relays: Vec<String>,
    /// True only when the corresponding private OpenMLS bundle is durably
    /// stored and can be looked up for Welcome processing.
    pub local: bool,
    /// True when this exact event id was discovered from a relay.
    pub relay: bool,
}

/// Durable ownership classification for one inventory row.
///
/// Classification comes from durable lifecycle references, never an empty
/// event ID, timestamp, or pubkey match. `AccountKeyPackageRecord::local` is
/// true exactly when this is not [`NotLocal`](Self::NotLocal).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountKeyPackageLocalState {
    /// No corresponding durably owned private bundle.
    NotLocal,
    /// Owned ref equals the durable current ref.
    Current,
    /// Owned ref equals the durable pending replacement ref.
    PendingReplacement,
    /// Owned ref occurs in durable retained material.
    RetainedPrivateMaterial,
    /// Genuinely owned, but not classified by the durable lifecycle
    /// (including legacy or unclassified cases).
    OtherOwned,
}

impl AccountKeyPackageLocalState {
    /// True for every state that has a usable local private bundle.
    #[must_use]
    pub const fn is_local(self) -> bool {
        !matches!(self, Self::NotLocal)
    }
}

/// One KeyPackage inventory row plus its typed local provenance.
///
/// `record.local` and `record.relay` remain orthogonal facts.
/// `record.relay` means a validated relay observation, never merely an
/// authored event or a configured relay. `local_state` and `record.relay`
/// are the authoritative display distinctions; `published_at` and
/// `source_relays` keep their legacy semantics and are not publication proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountKeyPackageInventoryEntry {
    pub record: AccountKeyPackageRecord,
    pub local_state: AccountKeyPackageLocalState,
}

/// Observed relay history for an account's kind-30443 KeyPackage events.
///
/// This is the validated, event-ID-deduplicated window returned by a single
/// fetch — current and superseded events together. `is_current` is the winner
/// only among those observed valid events, not a global relay guarantee.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountKeyPackageRelayEvent {
    pub account_id_hex: String,
    /// Exact validated `d` tag / addressable slot.
    pub key_package_id: String,
    pub key_package_ref_hex: String,
    pub key_package_event_id: String,
    /// Relay event timestamp. Never a local overlay time.
    pub created_at: u64,
    pub key_package_bytes: usize,
    /// Normalized observations for this exact event.
    pub source_relays: Vec<String>,
    /// Winner only within this returned validated window.
    pub is_current: bool,
}

/// Per-account unread aggregate, suitable for an account-switcher and
/// application badge (mdk#461, mdk#1460). Computed from each account's
/// materialized chat-list projection without loading a full session/timeline,
/// so it can be reported for accounts that are not the active/running one.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountUnread {
    pub account_id_hex: String,
    /// Unread messages in eligible active, accepted, unarchived conversations.
    pub unread_count: u64,
    /// Number of eligible conversations that require badge attention:
    /// unread messages, a manual-unread reminder, or a pending invitation.
    pub unread_conversations: u64,
    /// Active unarchived pending invitations (one each) and accepted manual
    /// reminders with no unread messages. Invite message counts stay suppressed.
    /// `unread_count + attention_only_conversations` is the application badge.
    #[serde(default)]
    pub attention_only_conversations: u64,
    /// Whether the account has any badge-worthy conversation, including a
    /// pending invitation or manual-only reminder with no unread messages.
    pub has_unread: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct AccountState {
    pub(crate) label: String,
    #[serde(default)]
    pub(crate) seen_events: Vec<String>,
    #[serde(default)]
    pub(crate) last_transport_timestamp: Option<u64>,
    #[serde(default)]
    pub(crate) groups: group_mirror::GroupMirror,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AppMessageProjection {
    pub authority: Option<cgka_traits::app_event::AppMessageAuthority>,
    pub(crate) message_id_hex: String,
    pub(crate) source_message_id_hex: Option<String>,
    pub(crate) direction: String,
    pub(crate) group_id_hex: String,
    pub(crate) sender: String,
    pub(crate) plaintext: String,
    pub(crate) kind: u64,
    pub(crate) tags: Vec<Vec<String>>,
    pub(crate) source_epoch: Option<u64>,
    pub(crate) retention: Option<AppMessageRetentionDecision>,
    pub(crate) recorded_at: Option<u64>,
    /// Transport id of the originating commit for a synthesized kind-1210 group
    /// system row, so the row can be invalidated by origin commit if that commit
    /// loses a fork. `None` for all other projections.
    pub(crate) origin_commit_id: Option<String>,
    /// True only for a delete whose authenticated sender may moderate other
    /// members' messages (group admin, non-direct group), evaluated against
    /// the signed MLS group state when the delete is recorded and persisted
    /// with the event. `false` for every other projection.
    pub(crate) moderation_grant: bool,
}

#[derive(Clone)]
struct AccountProfile {
    account_id_hex: String,
    inbox_endpoints: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct KeyPackageRecord {
    account_label: String,
    account_id_hex: String,
    #[serde(default)]
    key_package_id: String,
    #[serde(default)]
    key_package_ref_hex: String,
    #[serde(default)]
    key_package_event_id: String,
    #[serde(default)]
    published_at: u64,
    key_package_hex: String,
}

pub(crate) struct OpenAppAccount {
    runtime: Box<AppRuntime>,
    /// The app's own clone of the engine's connection, for the storage-only
    /// work it schedules: the draft-commit observer and legacy message
    /// promotion. Declared before the session guard, like the runtime.
    engine_storage: SqliteAccountStorage,
    audit_v5_peel_slot: Arc<Mutex<client::audit_v5_probe::PeelSlot>>,
    /// Where the Welcome peeler puts the pairing messages it opens; `None`
    /// unless device groups are on.
    pairing_inbox: Option<client::device_pairing::PairingInbox>,
    session_guard: AppAccountSessionGuard,
    adapter: MarmotRelayPlaneAccountAdapter,
    routing: AppTransportRouting,
    state: AccountState,
    delivery_overflow_recovery_pending: bool,
    signer: Arc<dyn transport_nostr_peeler::MarmotNostrSigner>,
    blossom_http_transport: crate::media::BlossomHttpTransport,
    ratchet_tree_custody_changed: Arc<std::sync::atomic::AtomicBool>,
}

struct AppAccountSessionGuard {
    label: String,
    owners: Arc<Mutex<HashSet<String>>>,
}

impl Drop for AppAccountSessionGuard {
    fn drop(&mut self) {
        self.owners
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&self.label);
    }
}

impl MarmotApp {
    /// Dev/test convenience constructor — see [`MarmotApp::with_relays`]. Not a
    /// production entry point; hidden from the public API docs.
    #[doc(hidden)]
    pub fn with_relay(root: impl AsRef<Path>, relay_url: impl Into<String>) -> Self {
        Self::with_relays(root, vec![relay_url.into()])
    }

    /// Snapshot the device-local relay telemetry of this app's relay plane.
    ///
    /// Aggregate and privacy-safe. Live numbers accumulate in the long-running
    /// daemon runtime; a standalone command queries its own (typically empty)
    /// relay plane.
    pub async fn relay_telemetry(&self) -> RelayTelemetrySnapshot {
        self.inner.relay_plane.relay_telemetry().await
    }

    /// Narrow network-sourced relay-list endpoints to the ones this device is
    /// willing to dial, whether the list belongs to this device's local account
    /// or to another account. Published data remains untrusted in both cases;
    /// filtering affects only the operation's route and never rewrites the list.
    ///
    /// Routes to the same host-safety rule configured endpoints face; see
    /// [`RelaySafetyPolicy::retain_safe_endpoints`] for why a published list
    /// filters rather than fails.
    pub(crate) fn retain_safe_discovered_endpoints(
        &self,
        endpoints: Vec<TransportEndpoint>,
        context: &str,
    ) -> Vec<TransportEndpoint> {
        self.inner
            .relay_plane
            .retain_safe_discovered_endpoints(endpoints, context)
    }

    /// A relay's caps for the time-sliced history sweep (#2660), from its
    /// NIP-11 document behind the relay dial gate and cached per canonical
    /// relay URL. `None` (unknown) when the document is missing, malformed,
    /// unreachable or refused, so the sweep infers the cap from full replies.
    /// A document that advertises nothing is known: it reads as
    /// [`RelayCaps::default`](transport_nostr_adapter::sweep::RelayCaps).
    ///
    /// Nothing refreshes in the background: a call on a stale entry fetches
    /// again, so call it when a relay reconnects. Caps compare by value, so a
    /// caller sees a change by comparing a known read with the caps it
    /// planned with. An unknown read means no information, not a change: a
    /// failed fetch reads as unknown until a later one succeeds.
    #[cfg(test)]
    pub(crate) async fn relay_caps(
        &self,
        endpoint: &str,
    ) -> Option<transport_nostr_adapter::sweep::RelayCaps> {
        self.inner
            .relay_caps
            .caps_with_policy(endpoint, &self.inner.config.relay_safety_policy())
            .await
    }

    /// Non-dialing read of the cached NIP-11 capability snapshot and effective
    /// limits for `endpoint`, ready for `AccountRelayHealth` projection.
    pub(crate) fn cached_relay_info(&self, endpoint: &str) -> relay_caps::CachedRelayInfo {
        let deployment_limit = relay_event_limits::configured_limit_for(
            &self.inner.config.deployment.relay_event_limits,
            endpoint,
        );
        self.inner.relay_caps.cached_relay_info_with_policy(
            endpoint,
            &self.inner.config.relay_safety_policy(),
            deployment_limit,
        )
    }

    /// Non-dialing read of effective cached limits for `endpoint`.
    #[cfg(test)]
    pub(crate) fn cached_effective_limits(
        &self,
        endpoint: &str,
    ) -> relay_caps::CachedEffectiveLimits {
        let deployment_limit = relay_event_limits::configured_limit_for(
            &self.inner.config.deployment.relay_event_limits,
            endpoint,
        );
        self.inner.relay_caps.cached_effective_limits_with_policy(
            endpoint,
            &self.inner.config.relay_safety_policy(),
            deployment_limit,
        )
    }

    /// Whether proactive NIP-11 warming is enabled for this app instance.
    pub(crate) fn relay_caps_warming_enabled(&self) -> bool {
        !self.inner.relay_caps.is_offline_disabled()
    }

    /// Run one bounded NIP-11 capability warming pass for `label`'s
    /// policy-allowed account and deployment default relays (up to
    /// `MAX_WARM_RELAYS`, skipping fresh entries and deduplicating against any
    /// in-flight background worker fetch).
    ///
    /// Intended for one-shot callers such as `wn relays health --check` that
    /// shut down the runtime immediately after reading health so in-flight
    /// NIP-11 fetches complete and persist before teardown.
    pub async fn warm_account_relay_caps(&self, label: &str) -> Result<(), AppError> {
        if !self.relay_caps_warming_enabled() {
            return Ok(());
        }
        let targets = self.relay_caps_warm_targets(label)?;
        if targets.is_empty() {
            return Ok(());
        }
        self.inner
            .relay_caps
            .warm_relays_with_policy(&targets, &self.inner.config.relay_safety_policy())
            .await;
        Ok(())
    }

    /// Earliest proactive NIP-11 refresh delay for `label`'s cached `Available`
    /// relay documents, if any are currently in memory.
    pub(crate) fn next_relay_caps_refresh_delay(&self, label: &str) -> Option<Duration> {
        if !self.relay_caps_warming_enabled() {
            return None;
        }
        let targets = self.relay_caps_warm_targets(label).ok()?;
        if targets.is_empty() {
            return None;
        }
        self.inner.relay_caps.next_nip11_refresh_delay_with_policy(
            &targets,
            &self.inner.config.relay_safety_policy(),
            tokio::time::Instant::now(),
        )
    }

    /// Proactively warm cached NIP-11 documents for up to
    /// [`relay_caps::MAX_WARM_RELAYS`] allowed unique relays.
    #[cfg(test)]
    pub(crate) async fn warm_relay_caps(&self, endpoints: &[String]) {
        self.inner
            .relay_caps
            .warm_relays_with_policy(endpoints, &self.inner.config.relay_safety_policy())
            .await;
    }

    /// Effective settings for this app instance, including its active consent permit.
    /// An unstarted instance reports export disabled even if a grant is persisted.
    /// Read `usage_diagnostics_settings` for the consent decision before startup.
    pub fn relay_telemetry_settings(&self) -> Result<RelayTelemetrySettings, AppError> {
        let mut settings =
            normalize_relay_telemetry_settings(relay_telemetry_settings_from_storage(
                self.shared_storage()?.relay_telemetry_settings()?,
            ))?;
        settings.export_enabled = self.inner.product_analytics.permit().is_some();
        Ok(settings)
    }

    /// Deprecated consent control: use `set_usage_diagnostics_consent` instead.
    /// Disable revokes both exporters; enable requires an existing combined grant.
    /// Retained for interval configuration and source compatibility.
    pub fn set_relay_telemetry_settings(
        &self,
        settings: RelayTelemetrySettings,
    ) -> Result<RelayTelemetrySettings, AppError> {
        let settings = normalize_relay_telemetry_settings(settings)?;
        if settings.export_enabled && self.inner.product_analytics.permit().is_none() {
            return Err(ProductAnalyticsError::ConsentRequired.into());
        }
        if !settings.export_enabled {
            self.set_usage_diagnostics_consent(false)?;
        }
        self.shared_storage()?
            .set_relay_telemetry_settings(&relay_telemetry_settings_to_storage(settings.clone()))?;
        Ok(settings)
    }

    pub fn relay_telemetry_export_config(&self) -> Result<RelayTelemetryExportConfig, AppError> {
        Ok(self
            .relay_telemetry_settings()?
            .export_config_with_runtime_and_endpoints(
                marmot_observability::RelayTelemetryRuntimeConfig::default(),
                self.service_endpoints(),
            ))
    }

    pub(crate) fn service_endpoints(&self) -> &MarmotServiceEndpoints {
        &self.inner.config.service_endpoints
    }

    pub(crate) fn deployment(&self) -> &MarmotDeployment {
        &self.inner.config.deployment
    }

    /// Public indexer relays used to resolve existing identities and spread
    /// newly generated accounts' public relay lists and profile metadata: the
    /// deployment's [`MarmotDeployment::discovery_indexer_relays`].
    ///
    /// A brand-new external-signer account (or an imported nsec) keeps its
    /// NIP-65 relay list (kind:10002) and profile (kind:0) on public indexers,
    /// not on the app's own messaging relays. Discovering an existing profile
    /// against the app's relays therefore finds nothing and the display name
    /// never resolves. These indexers give the directory preflight a discovery
    /// set distinct from the operational messaging relays, and directory reads
    /// stay available for imported and external-signer accounts even when
    /// local development relays suppress public writes. They are never adopted
    /// as the account's messaging relays.
    pub fn discovery_indexer_relays(&self) -> Vec<TransportEndpoint> {
        self.deployment().discovery_indexer_endpoints()
    }

    /// Whether this build may act on loopback-HTTP blob endpoints (dev/test
    /// only). Production builds return `false` and skip such endpoints in the
    /// upload/download act paths.
    /// Whether this runtime was explicitly configured to act on cleartext
    /// loopback blob endpoints for development or testing.
    ///
    /// Consumers that parse stored V1 media references outside the account
    /// worker must pass this same policy to the shared media parser so
    /// reference validation and the eventual fetch path cannot disagree.
    pub fn allow_loopback_blob_endpoints(&self) -> bool {
        self.inner.config.allow_loopback_blob_endpoints
    }

    /// The construction-time durable transport-cursor policy every client
    /// opened from this app applies (see [`CursorPersistence`]).
    pub(crate) fn cursor_persistence(&self) -> CursorPersistence {
        self.inner.config.cursor_persistence
    }

    /// Treat every live reply this app's accounts read as one the account
    /// pool's wire tap could not vouch for, as from a relay that sends a
    /// frame the tap cannot attribute: an empty live count then proves
    /// nothing (`ReplayLiveCount::sent_nothing`). For runner fixtures that
    /// seed debt on a quiet group, which the group's own empty live REQ
    /// would otherwise prove. Call it before cloning the app.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn with_unvouched_relay_replies_for_test(mut self) -> Self {
        self.inner_mut().unvouched_relay_replies = true;
        self
    }

    /// Whether live counts keep the wire tap's answer: always, outside
    /// fixtures that opt out.
    pub(crate) fn vouches_for_relay_replies(&self) -> bool {
        #[cfg(any(test, feature = "test-support"))]
        {
            !self.inner.unvouched_relay_replies
        }
        #[cfg(not(any(test, feature = "test-support")))]
        {
            true
        }
    }

    pub fn telemetry_install_id(&self) -> Result<String, AppError> {
        if self.inner.product_analytics.permit().is_none() {
            return Err(ProductAnalyticsError::ConsentRequired.into());
        }
        self.shared_storage()?
            .telemetry_install_id()?
            .ok_or_else(|| ProductAnalyticsError::ConsentRequired.into())
    }

    pub fn with_relay_and_config(
        root: impl AsRef<Path>,
        relay_url: impl Into<String>,
        config: MarmotAppConfig,
    ) -> Self {
        Self::with_relays_and_config(root, vec![relay_url.into()], config)
    }

    /// Dev/test-only convenience constructor. **Not a production entry point**
    /// and hidden from the public API docs: exclusive-root hosts open through
    /// [`MarmotApp::try_with_relays_and_account_home_and_config`], which owns
    /// the root exclusively and defaults the relay-safety gate to production
    /// posture (loopback rejected). This helper backs the crate's own tests,
    /// which drive in-process `MockRelay`s at loopback, so it opts the
    /// relay-safety gate into admitting loopback endpoints. It cannot be
    /// `#[cfg(test)]`-gated because the crate's integration tests
    /// (`crates/marmot-app/tests/*`) consume it through the public API. Callers
    /// that need an explicit posture pass a config through
    /// `with_relays_and_config`.
    #[doc(hidden)]
    pub fn with_relays(root: impl AsRef<Path>, relay_urls: Vec<String>) -> Self {
        Self::with_relays_and_config(
            root,
            relay_urls,
            MarmotAppConfig::white_noise()
                .with_allow_loopback_relay_endpoints(true)
                .with_open_ranking_provider(None, Vec::new()),
        )
    }

    pub fn with_relays_and_config(
        root: impl AsRef<Path>,
        relay_urls: Vec<String>,
        mut config: MarmotAppConfig,
    ) -> Self {
        // These relay-only constructors are dev/test entry points (production
        // opens through `try_with_relays_and_account_home_and_config` or
        // `with_prepared_root`). Explicit test-policy builds default them to
        // instant settlement so multi-client tests are deterministic. Normal
        // debug and release builds keep the pinned window.
        if cfg!(feature = "test-policy-overrides") && config.dev_settlement_quiescence_ms.is_none()
        {
            config.dev_settlement_quiescence_ms = Some(0);
        }
        // In dev/test builds, offline relay-only constructors (`with_relay*`)
        // must never upload ephemeral test ratchet trees to White Noise's live
        // public Blossom servers or RFC 863 discard placeholders
        // (`http://127.0.0.1:9`) when the caller did not point at a local test
        // Blossom server. Release builds and production entry points
        // (`with_relays_and_account_home*`) keep Policy A active unconditionally.
        let suppress_live_blossom = cfg!(any(
            test,
            debug_assertions,
            feature = "test-policy-overrides",
            feature = "test-support"
        )) && !config.deployment.new_group_media_endpoints.is_empty()
            && (config.deployment.new_group_media_endpoints
                == MarmotDeployment::white_noise().new_group_media_endpoints
                || config
                    .deployment
                    .new_group_media_endpoints
                    .iter()
                    .all(|endpoint| endpoint.trim_end_matches('/') == "http://127.0.0.1:9"));
        let root = root.as_ref();
        let mut app = Self::with_resolved_root(
            root.to_path_buf(),
            relay_urls,
            AccountHome::open(root),
            config,
        );
        if suppress_live_blossom {
            Arc::make_mut(&mut app.inner).suppress_live_blossom_ratchet_tree_uploads = true;
        }
        app
    }

    /// Constructor for tests and embeddings that coordinate root ownership
    /// externally.
    ///
    /// Like [`Self::with_relays`] and [`Self::with_relays_and_config`], this
    /// does not load the root's saved network policy: without an installed
    /// policy, clients follow the `WN_SOCKS5_*` environment, and with none set
    /// they connect directly. Production hosts open through
    /// [`Self::try_with_relays_and_account_home_and_config`] or
    /// [`Self::with_prepared_root`], which install the saved policy first.
    ///
    /// Independently scheduled processes must use
    /// [`Self::try_with_relays_and_account_home_and_config`].
    #[doc(hidden)]
    pub fn with_relays_and_account_home(
        root: impl AsRef<Path>,
        relay_urls: Vec<String>,
        account_home: AccountHome,
    ) -> Result<Self, AppError> {
        Self::with_relays_and_account_home_and_config(
            root,
            relay_urls,
            account_home,
            MarmotAppConfig::white_noise(),
        )
    }

    /// Constructor for tests and embeddings that coordinate ownership
    /// externally. Resolves the shared-storage root before constructing the app.
    /// A relative `AccountHome` root is fixed to an absolute path here; if the
    /// host can change its working directory, it must still construct the
    /// secret store with an absolute path.
    ///
    /// Independently scheduled processes sharing a root must use
    /// [`Self::try_with_relays_and_account_home_and_config`] so independently
    /// hydrated runtimes cannot write the same root concurrently.
    #[doc(hidden)]
    pub fn with_relays_and_account_home_and_config(
        root: impl AsRef<Path>,
        relay_urls: Vec<String>,
        account_home: AccountHome,
        config: MarmotAppConfig,
    ) -> Result<Self, AppError> {
        let root = network_policy::resolve_root(root.as_ref())?;
        Ok(Self::with_resolved_root(
            root,
            relay_urls,
            account_home.with_absolute_root()?,
            config,
        ))
    }

    /// Open an app on the root the caller already prepared and leased. Load
    /// the policy from that same path before constructing the relay plane.
    /// The caller's lease covers the read, so this takes none of its own and
    /// works under an exclusive lease.
    #[doc(hidden)]
    pub fn with_prepared_root(
        root: &PreparedMarmotRoot,
        relay_urls: Vec<String>,
        account_home: AccountHome,
        config: MarmotAppConfig,
    ) -> Result<Self, AppError> {
        network_policy::install_network_policy_at(root.as_path())?;
        Ok(Self::with_resolved_root(
            root.as_path().to_path_buf(),
            relay_urls,
            account_home.with_absolute_root()?,
            config,
        ))
    }

    fn with_resolved_root(
        root: PathBuf,
        relay_urls: Vec<String>,
        account_home: AccountHome,
        mut config: MarmotAppConfig,
    ) -> Self {
        // Unit tests skip SQLCipher's memory security and full fsync, which
        // made up most of their run time. They change nothing a test here
        // observes; storage-sqlite's own tests pin the production settings.
        #[cfg(test)]
        storage_sqlite::relax_storage_for_test_process();
        // `deployment` is a public field, so a struct literal can skip
        // `with_deployment`; normalize once where the app keeps it.
        config.deployment = config.deployment.normalize();
        let relay_plane = MarmotRelayPlane::runtime_default_with_relay_safety(
            APP_RUNTIME_RELAY_REBUILD_LOOKBACK,
            config.relay_safety_policy(),
        );
        marmot_observability::hand_in_http_builder(network_proxy::http_builder);
        let product_analytics = marmot_observability::ProductRecorder::default();
        marmot_observability::wiring::silence(
            &product_analytics,
            config.usage_diagnostics_silent
                || config.cursor_persistence == CursorPersistence::Frozen,
        );
        let root_path = root;
        let storage_closed = Arc::new(AtomicBool::new(false));
        let storage_lifecycle = Arc::new(RwLock::new(()));
        let root_closers = root_closers::RootClosers::default();
        let shared_storage = Arc::new(Mutex::new(None));
        let relay_caps = relay_caps::RelayCapsCache::with_storage_opener({
            let root_path = root_path.clone();
            let storage_closed = Arc::clone(&storage_closed);
            let storage_lifecycle = Arc::clone(&storage_lifecycle);
            let root_closers = root_closers.clone();
            let shared_storage = Arc::clone(&shared_storage);
            move || match open_shared_storage_from_handles(
                &root_path,
                &storage_closed,
                &storage_lifecycle,
                &root_closers,
                &shared_storage,
            ) {
                Ok(open) => Some(open.storage),
                Err(_) => {
                    tracing::debug!(
                        target: "marmot_app::relay_caps",
                        method = "open_shared_storage_for_relay_caps",
                        storage_closed = storage_closed.load(Ordering::Acquire),
                        "shared storage unavailable for relay capability cache"
                    );
                    None
                }
            }
        });
        Self {
            inner: Arc::new(MarmotAppInner {
                #[cfg(test)]
                notification_dispatches: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                #[cfg(test)]
                recovery_runner_paused_idle: tokio::sync::watch::channel(Default::default()).0,
                root: root_path,
                root_runtime_lease: Arc::new(Mutex::new(None)),
                onboarding_transactions: Arc::default(),
                forget_slots: Arc::new(tokio::sync::Semaphore::new(2)),
                storage_closed,
                storage_close_completed: Arc::new(AtomicBool::new(false)),
                storage_lifecycle,
                root_closers,
                audit_export_lifecycle: audit_export_lifecycle::AuditExportLifecycle::default(),
                relay_urls,
                account_home,
                relay_plane,
                relay_caps,
                #[cfg(any(test, feature = "test-support"))]
                unvouched_relay_replies: false,
                #[cfg(any(test, feature = "test-support"))]
                test_session_clock: None,
                config,
                block_list_locks: Arc::default(),
                relay_list_edit_locks: Arc::default(),
                acknowledged_relay_list_heads: Arc::default(),
                timeline_read_policies: Arc::default(),
                moderation_reports: Arc::default(),
                block_list_updates: Arc::new(tokio::sync::watch::channel(HashMap::new()).0),
                welcome_waves_in_flight: Default::default(),
                account_storages: Arc::new(Mutex::new(HashMap::new())),
                account_open_progress: Arc::default(),
                account_media_stores: Arc::new(Mutex::new(HashMap::new())),
                legacy_media_migrations: Arc::default(),
                close_registry: Default::default(),
                account_session_owners: Arc::new(Mutex::new(HashSet::new())),
                directory_caches: Arc::new(Mutex::new(HashMap::new())),
                directory_state: nostr_directory::DirectoryState::default(),
                #[cfg(test)]
                directory_test_clock: None,
                #[cfg(test)]
                chat_list_virtual_clock: None,
                #[cfg(test)]
                directory_cache_open_count: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                #[cfg(test)]
                directory_handle_acquire_count: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                #[cfg(test)]
                local_open_gates: local_open_test_gate::LocalOpenGates::default(),
                #[cfg(test)]
                contended_storage_closes: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                #[cfg(test)]
                inventory_snapshot_between_reads: Arc::new(Mutex::new(None)),
                #[cfg(any(test, feature = "test-support"))]
                test_relay_client: None,
                #[cfg(test)]
                test_blossom_transport: None,
                #[cfg(test)]
                audit_v5_peel_slot: None,
                #[cfg(test)]
                test_fail_unlink_mark: Arc::default(),
                #[cfg(test)]
                test_fail_runner_preparation: Arc::default(),
                #[cfg(test)]
                test_sign_out_leaving_wait: Arc::default(),
                #[cfg(test)]
                extra_supported_app_components: Vec::new(),
                suppress_live_blossom_ratchet_tree_uploads: false,
                #[cfg(test)]
                test_ratchet_tree_inline_threshold_bytes: None,
                shared_storage,
                presentation_signals: Arc::new(Default::default()),
                sign_in_nudges: Arc::new(Default::default()),
                reinit_lineage_generation: Arc::new(std::sync::atomic::AtomicU64::new(0)),
                device_group_wakes: Arc::new(Default::default()),
                unlinked_publish_stops: Arc::default(),
                signing_out_accounts: Arc::default(),
                account_state_ready: Arc::new(Mutex::new(HashSet::new())),
                chat_list_projection_warmed: Arc::new(Mutex::new(HashSet::new())),
                chat_list_projection_stale: Arc::default(),
                audit_log_source: Arc::default(),
                audit_recorders: Arc::default(),
                product_analytics,
                startup_diagnostics: Default::default(),
                external_signers: Arc::new(Mutex::new(HashMap::new())),
                nip46_owner: Arc::new(()),
                nip46_sessions: Arc::default(),
                nip46_adoptions: Arc::default(),
                public_indexer_copy_tasks: Arc::new(Mutex::new(PublicIndexerCopyTasks::default())),
                replaceable_identity_created_at: Arc::new(Mutex::new(HashMap::new())),
                relay_list_replication: Arc::default(),
                sticker_mutation_locks: Arc::new(Mutex::new(HashMap::new())),
                emoji_set_mutation_locks: Arc::new(Mutex::new(HashMap::new())),
                push_server_relay_lookups: Arc::default(),
                emoji_install_stop: tokio_util::sync::CancellationToken::new(),
            }),
        }
    }

    /// Constructor that exclusively owns the Marmot root across processes for
    /// the full lifetime of every resulting app/runtime clone.
    ///
    /// Acquisition is nonblocking. [`AppError::RuntimeBusy`] means a different
    /// process or independently constructed runtime currently owns the root.
    /// Hosts should retry later or take a bounded fallback path; they must not
    /// construct an unleased runtime against the same root.
    pub fn try_with_relays_and_account_home_and_config(
        root: impl AsRef<Path>,
        relay_urls: Vec<String>,
        account_home: AccountHome,
        config: MarmotAppConfig,
    ) -> Result<Self, AppError> {
        let root = std::path::absolute(root.as_ref())?;
        fs_private::create_missing_dirs_private(&root)?;
        let root = root.canonicalize()?;
        let account_home = account_home.with_absolute_root()?;
        let lease = MarmotRootRuntimeLease::try_acquire(&root)?;
        // Every process (including notification extensions and workers) loads
        // the installation policy before a relay plane or HTTP client exists.
        // An unreadable saved policy fails closed here. Saved credentials are
        // read from the keyring service recorded with them.
        network_policy::install_network_policy_at(&root)?;
        audit_log::cleanup_legacy_audit_logs(&root);
        if std::fs::canonicalize(account_home.root()).is_ok_and(|path| path == root)
            && let Err(_err) = account_home.reconcile_pending_credential_cleanups()
        {
            tracing::warn!(
                target: "marmot_app::account",
                method = "try_with_relays_and_account_home_and_config",
                "failed to reconcile pending credential cleanups on startup"
            );
        }
        let app = Self::with_resolved_root(root, relay_urls, account_home, config);
        *app.inner
            .root_runtime_lease
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(lease);
        audit_log::cleanup_expired_audit_logs(&app);
        Ok(app)
    }

    pub fn runtime(&self) -> MarmotAppRuntime {
        MarmotAppRuntime::new(self.clone())
    }

    #[cfg(test)]
    fn account_storage_cached_for_test(&self, label: &str) -> bool {
        self.inner
            .account_storages
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .contains_key(label)
    }

    #[cfg(test)]
    pub(crate) fn install_local_open_gate(
        &self,
        account_ref: &str,
        stage: AccountStartupStage,
        reached: std::sync::mpsc::Sender<()>,
        proceed: std::sync::mpsc::Receiver<()>,
    ) -> Result<(), AppError> {
        let label = self.account_home().account(account_ref)?.label;
        self.inner
            .local_open_gates
            .install(label, stage, reached, proceed);
        Ok(())
    }

    /// Open the account's exclusive in-memory engine session.
    ///
    /// Only one [`AppClient`] for an account may exist within a [`MarmotApp`]
    /// (including its clones and managed runtime workers). A concurrent open
    /// returns [`AppError::AccountSessionBusy`]. Drop the owning client before
    /// retrying.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn client(&self, label: &str) -> Result<AppClient, AppError> {
        self.client_with_relay_plane(label, &self.direct_client_relay_plane(), None)
            .await
    }

    /// Persist one synthetic app event into the account's SQLCipher app storage
    /// for offline FFI/media boundary tests and fuzz harnesses.
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn record_app_event_for_test(
        &self,
        label: &str,
        event: &storage_sqlite::StoredAppEvent,
    ) -> Result<(), AppError> {
        self.account_storage(label)?
            .app_storage()
            .record_app_event(event)?;
        Ok(())
    }

    /// Run one sync pass for the account on a client this call opens, owns
    /// and drops: the one-shot catch-up `wn sync` runs. Hosts that keep
    /// accounts running sync through [`MarmotAppRuntime`] instead.
    ///
    /// The two failures stay apart. The outer error is the open failing,
    /// before anything syncs: an unknown account, or
    /// [`AppError::AccountSessionBusy`] while a runtime worker or another open
    /// from this [`MarmotApp`] holds the account's engine session. The inner
    /// result is the pass: a [`SyncFailure`] carries the prefix the pass had
    /// already applied durably, which the caller must report.
    pub async fn sync_account(
        &self,
        label: &str,
    ) -> Result<Result<SyncSummary, SyncFailure>, AppError> {
        let relay_plane = self.direct_client_relay_plane();
        let mut client =
            client::boxed(|| self.client_with_relay_plane(label, &relay_plane, None)).await?;
        // Boxed: the pass nests deep enough that one more layer of future
        // overflows the compiler's layout query depth in a caller such as
        // `wn`'s command future.
        let mut summary = match client::boxed(|| client.sync_with_partial_progress()).await {
            Ok(summary) => summary,
            Err(failure) => return Ok(Err(failure)),
        };
        // A one-shot `sync_account` has no long-lived `AccountWorker` to drive
        // off-worker `0xF2E1` external ratchet-tree fetches after the relay
        // drain, so drive due trusted fetches here and drain any waiting group
        // traffic for newly joined groups before dropping the client. Any
        // failure after the initial sync has started must return `SyncFailure`
        // carrying the already-applied `summary`.
        let fetched = match client::boxed(|| {
            client.drive_due_ratchet_tree_fetches_for_one_shot_sync(&mut summary)
        })
        .await
        {
            Ok(changed) => changed,
            Err(error) => return Ok(Err(SyncFailure::new(summary, error))),
        };
        if fetched {
            match client::boxed(|| client.sync_with_partial_progress()).await {
                Ok(follow_up) => summary.merge(follow_up),
                Err(mut failure) => {
                    summary.merge(std::mem::take(&mut failure.partial_summary));
                    failure.partial_summary = summary;
                    return Ok(Err(failure));
                }
            }
        }
        Ok(Ok(summary))
    }

    /// The relay plane a directly owned client opens on: full history, or a
    /// unit test's scripted relay client.
    fn direct_client_relay_plane(&self) -> MarmotRelayPlane {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(client) = &self.inner.test_relay_client {
            return MarmotRelayPlane::new_with_loopback(
                None,
                client.clone(),
                self.inner.config.allow_loopback_relay_endpoints,
            );
        }
        MarmotRelayPlane::full_history_with_relay_safety(self.inner.config.relay_safety_policy())
    }

    async fn runtime_local_client(
        &self,
        label: &str,
        relay_plane: &MarmotRelayPlane,
        lifecycle: runtime::RuntimeLifecycle,
        startup_progress: Option<&AccountStartupProgress>,
        tasks: Option<&runtime::account_worker::WorkerTaskScope>,
    ) -> Result<AppClient, AppError> {
        // Deferred hydration (mdk#1161): the account worker drives the
        // background per-group hydration pipeline after signalling local
        // readiness, so runtime opens stay flat in stored-group count.
        self.local_client_with_relay_plane_and_hydration_scoped(
            label,
            relay_plane,
            Some(lifecycle),
            true,
            startup_progress,
            tasks,
        )
        .await
    }

    async fn client_with_relay_plane(
        &self,
        label: &str,
        relay_plane: &MarmotRelayPlane,
        lifecycle: Option<runtime::RuntimeLifecycle>,
    ) -> Result<AppClient, AppError> {
        let mut client = self
            .local_client_with_relay_plane(label, relay_plane, lifecycle.clone())
            .await?;
        client.prepare_transport().await?;
        if let Some(lifecycle) = &lifecycle {
            lifecycle.ensure_running()?;
        }
        // An unlinked client does no maintenance (mdk#2628 D67).
        if !client.device_unlinked() {
            self.finish_client_open_network_maintenance(&mut client)
                .await;
        }
        // Seated here, where the client is already held: in `client()` the
        // extra await would copy the client through its stack.
        client.seat_recovery_runner_in_place().await?;
        Ok(client)
    }

    async fn local_client_with_relay_plane(
        &self,
        label: &str,
        relay_plane: &MarmotRelayPlane,
        lifecycle: Option<runtime::RuntimeLifecycle>,
    ) -> Result<AppClient, AppError> {
        let defer_group_hydration = self.cursor_persistence() == CursorPersistence::Frozen;
        self.local_client_with_relay_plane_and_hydration(
            label,
            relay_plane,
            lifecycle,
            defer_group_hydration,
            None,
        )
        .await
    }

    async fn local_client_with_relay_plane_and_hydration(
        &self,
        label: &str,
        relay_plane: &MarmotRelayPlane,
        lifecycle: Option<runtime::RuntimeLifecycle>,
        defer_group_hydration: bool,
        startup_progress: Option<&AccountStartupProgress>,
    ) -> Result<AppClient, AppError> {
        self.local_client_with_relay_plane_and_hydration_scoped(
            label,
            relay_plane,
            lifecycle,
            defer_group_hydration,
            startup_progress,
            None,
        )
        .await
    }

    async fn local_client_with_relay_plane_and_hydration_scoped(
        &self,
        label: &str,
        relay_plane: &MarmotRelayPlane,
        lifecycle: Option<runtime::RuntimeLifecycle>,
        defer_group_hydration: bool,
        startup_progress: Option<&AccountStartupProgress>,
        tasks: Option<&runtime::account_worker::WorkerTaskScope>,
    ) -> Result<AppClient, AppError> {
        let app = self.clone();
        // Resolve every supported account ref before touching label-keyed
        // caches or the session-owner registry.
        let account = self.account_home().account(label)?;
        // An account its device group unlinked never runs on this device
        // again: it can only be wiped (mdk#2628 D67).
        if account.unlinked {
            return Err(AppError::AccountHome(
                marmot_account::AccountHomeError::AccountUnlinked(account.label),
            ));
        }
        let account_id_hex = account.account_id_hex;
        let label = account.label;
        let relay_plane_for_open = relay_plane.clone();
        let permit = lifecycle
            .as_ref()
            .map(|lifecycle| lifecycle.begin_account_open(&account_id_hex))
            .transpose()?;
        // Only a starting worker records stage spans; other opens pass `None`.
        let enter_stage = |progress: Option<&AccountStartupProgress>, stage| {
            if let Some(progress) = progress {
                progress.enter(stage);
            }
        };
        enter_stage(startup_progress, AccountStartupStage::OpenQueued);
        let blocking_progress = startup_progress.cloned();
        let cancel = tasks.map(runtime::account_worker::WorkerTaskScope::token);
        // Transfer the opened account through a oneshot inside the blocking
        // closure so if this future is cancelled or aborted while opening, the
        // rejected `OpenedAccount` (and its session-owner guard) drops BEFORE
        // `_permit` and the `WorkerTaskScope` token drop (mdk#3801).
        let (open_tx, open_rx) = tokio::sync::oneshot::channel();
        let run_open = move || {
            let _permit = permit;
            if cancel
                .as_ref()
                .is_some_and(tokio_util::sync::CancellationToken::is_cancelled)
            {
                let _ = open_tx.send(Err(AppError::TransportClosed));
                return;
            }
            enter_stage(
                blocking_progress.as_ref(),
                AccountStartupStage::AccountState,
            );
            let open = match app.ensure_account_state(&label) {
                Ok(()) => {
                    enter_stage(blocking_progress.as_ref(), AccountStartupStage::SessionOpen);
                    let open =
                        app.open_account(&label, &relay_plane_for_open, defer_group_hydration);
                    #[cfg(test)]
                    app.inner
                        .local_open_gates
                        .wait(&label, AccountStartupStage::SessionOpen);
                    open
                }
                Err(error) => Err(error),
            };
            if let Err(rejected) = open_tx.send(open) {
                drop(rejected);
            }
        };
        if let Some(tasks) = tasks {
            tasks.spawn_blocking(run_open);
        } else {
            tokio::task::spawn_blocking(run_open);
        }
        let open = open_rx
            .await
            .map_err(|_| AppError::BlockingTask("blocking account open task failed".into()))??;
        enter_stage(startup_progress, AccountStartupStage::ClientRestore);
        if let Some(lifecycle) = &lifecycle {
            lifecycle.ensure_running()?;
        }
        let seen_events_index = open.state.seen_events.iter().cloned().collect();
        let checkpointed_transport_timestamp = open.state.last_transport_timestamp;
        // The wedge clock is the one detector threshold a test has to be able
        // to shorten: its production value is an hour, and reading a clock
        // inside the detector instead would cost the I/O-freedom the policy
        // module is built on.
        let wedge_rearm_interval_ms = if cfg!(feature = "test-policy-overrides")
            && let Some(ms) = self.inner.config.dev_epoch_stall_wedge_rearm_interval_ms
        {
            ms
        } else {
            crate::client::history_recovery::epoch_stall::EPOCH_STALL_WEDGE_REARM_INTERVAL_MS
        };
        let _ = open.runtime.take_maintenance_activity();
        let recovery_owner = client::recovery::AccountRecoveryOwner::open();
        // Before the client activates any REQ; a failed read trusts none.
        let live_coverage = client::LiveCoverage::open(
            self.account_storage(&open.state.label)?
                .app_storage()
                .recovery_coverage_mark()
                .ok(),
            &open.adapter,
        )
        .await;
        let push_repairs = Box::new(client::push::PushRepairs::load(
            &self.account_storage(&open.state.label)?.app_storage(),
        ));
        let cursor_audit_placements = open.adapter.delivery_placement_counts();
        let audit = open.runtime.audit_recorder().clone();
        let audit_v5_enabled = marmot_forensics::ForensicRecorder::records_v5(&audit);
        let sign_in_jitter = !open
            .runtime
            .maintenance_timing()
            .contention_jitter_max
            .is_zero();
        let mut client = AppClient {
            #[cfg(test)]
            test_after_checkpoint_save: None,
            #[cfg(test)]
            test_replay_sync_gate: None,
            audit_v5_probe: audit_v5_enabled.then(client::audit_v5_probe::WelcomeProbe::live),
            audit_v5_peel_slot: Some(open.audit_v5_peel_slot.clone()),
            audit,
            #[cfg(test)]
            test_fail_roster_read: false,
            #[cfg(test)]
            test_fail_epoch_gap_read: false,
            recovery_owner: Box::new(recovery_owner),
            history_recovery: Box::new(client::history_recovery::HistoryRecovery::new(
                client::history_recovery::HistoryRecoveryState {
                    // Unit tests run many directly owned clients in one process; each
                    // gets its own pool so one test's held job cannot stall another.
                    #[cfg(not(test))]
                    recovery_credits:
                        crate::runtime::account_worker::recovery_credits::shared_recovery_credit_pool(),
                    #[cfg(test)]
                    recovery_credits: crate::runtime::account_worker::recovery_credits::private_recovery_credit_pool_for_test(),
                    recovery_runner: Default::default(),
                    pending_recovery_status_updates: std::collections::HashSet::new(),
                    history_notice_baseline: None,
                    recovery_status_owed: false,
                    live_coverage: tokio::sync::Mutex::new(live_coverage),
                    pending_epoch_stall_escalations: Vec::new(),
                    runner_preparation_owed: false,
                    runner_pruned_floor: None,
                    settled_recovery_copies: std::collections::HashMap::new(),
                    recovery_copy_settled: false,
                    // Set with the open's goals, just below.
                    runner_prune_clock: self.wall_now_seconds(),
                    epoch_stall: crate::client::history_recovery::epoch_stall::EpochStallDetector::default()
                        .with_wedge_rearm_interval_ms(wedge_rearm_interval_ms),
                    pending_recovery_arm_writes: HashMap::new(),
                    pending_epoch_handoffs: HashMap::new(),
                    direct_handoffs_checked: std::collections::HashSet::new(),
                    released_backfill_reload_pending: true,
                    runner_post_join: HashMap::new(),
                },
            )),
            conversation_captures: Vec::new(),
            runtime_telemetry: None,
            send_telemetry: None,
            read_state: None,
            app: self.clone(),
            maintenance_observation_generation: self.inner.product_analytics.permit(),
            received_private_key_package_generation: 0,
            acceptances_recorded: false,
            invitation_decisions_changed: false,
            invitation_answers_await_epoch: false,
            invitation_work_held: false,
            invitations_settled: Vec::new(),
            device_group_work_changed: true,
            open_network_maintenance_deferred: false,
            small_state_edited: false,
            device_group_retry_at: None,
            runtime: open.runtime,
            engine_storage: open.engine_storage,
            _session_guard: open.session_guard,
            adapter: open.adapter,
            routing: open.routing,
            relay_plane: relay_plane.clone(),
            transport_signer: open.signer,
            blossom_http_transport: open.blossom_http_transport,
            state: open.state,
            seen_events_index,
            inbox_relay_checks: Default::default(),
            pending_seen_event_count: 0,
            pending_group_projection_updates: std::collections::HashSet::new(),
            stale_projection_groups: std::collections::HashSet::new(),
            announced_convergence_parks: std::collections::HashSet::new(),
            pending_convergence_park_notices: std::collections::HashSet::new(),
            // A fresh client cannot know what hosts last read.
            linked_devices_changed: true,
            device_labels_refresh_due: true,
            inactive_siblings: None,
            leaving_siblings: HashMap::new(),
            sibling_chat_gaps: Box::default(),
            pending_recovery_words: None,
            backup_restore: Box::default(),
            key_package_refresh_overdue: None,
            key_package_refresh_overdue_changed: true,
            sign_in_schedule: client::sign_ins::SignInSchedule::new_startup(sign_in_jitter),
            device_heartbeat_jitter: std::sync::Mutex::new(None),
            unrecognized_sign_ins_changed: true,
            observed_account_slot_ciphersuites: Default::default(),
            compromise_warning_changed: true,
            peer_pq_key_alerts_changed: false,
            pending_external_tree_invites_changed: false,
            ended_pq_key_groups_swept: false,
            compromise_warning_gather_due: true,
            device_link_changed: true,
            device_link_activity_changed: true,
            link_chat_progress: Box::default(),
            link_chat_add_due_at: None,
            link_chat_add_failed_until: HashMap::new(),
            account_pq_seed: Box::default(),
            chat_history_imports_changed: true,
            history_imports_inputs: None,
            listed_history_imports: Vec::new(),
            device_unlinked: false,
            cursor_audit_placements,
            pending_projection_updates: Vec::new(),
            pending_stitch_projection_updates: Vec::new(),
            pending_stitch_retire_hops: Vec::new(),
            pending_stitch_reinit_system_rows: Vec::new(),
            pending_stitch_head_syncs: Vec::new(),
            reinit_lineage_revision: 0,
            pending_applied_sync_summary: SyncSummary::default(),
            pending_applied_effects: Default::default(),
            pending_settled_scrub_groups: Vec::new(),
            pending_retention_prune_groups: Vec::new(),
            pending_reinit_stitch_after_commit: false,
            retained_projection_failures: 0,
            pending_resumed_message_notifications: Default::default(),
            pending_push_leaf_reconciliations: Default::default(),
            pending_push_v2_leaf_reconciliations: Default::default(),
            push_registration_share_queued: false,
            pending_member_add_push_shares: Default::default(),
            pending_own_add_push_snapshots: Default::default(),
            push_announce_timing: Default::default(),
            push_fetch_clock: Box::new(client::PushFetchClock::new(self.wall_now_ms())),
            accepted_push_announces: Default::default(),
            push_repairs,
            push_join_window_jitter: std::sync::Mutex::new(HashMap::new()),
            push_snapshot_due_at_ms: std::sync::Mutex::new(HashMap::new()),
            pending_failed_sync_summary: SyncSummary::default(),
            unannounced_summaries: Vec::new(),
            pending_native_sync_summary: SyncSummary::default(),
            native_sync_deliveries: 0,
            ordinary_drain_yielded_cursor_fence: false,
            pending_convergence_groups: std::collections::HashSet::new(),
            stale_commit_acknowledgements: std::collections::HashMap::new(),
            undelivered_commit_acknowledgements: std::collections::HashMap::new(),
            commit_delivery_gate_grace_secs: crate::client::COMMIT_DELIVERY_GATE_GRACE_SECS,
            pending_local_group_deletion_frontier_clears: std::collections::HashMap::new(),
            pending_application_event_acks: std::collections::HashSet::new(),
            fail_next_published_app_message_acknowledgement: cfg!(
                feature = "test-policy-overrides"
            ) && self
                .inner.config
                .dev_fail_published_app_message_acknowledgement,
            pending_runtime_group_subscription_refresh: false,
            pending_failed_receive_projection: false,
            #[cfg(test)]
            fail_next_runner_preparation: self
                .inner.test_fail_runner_preparation
                .swap(false, std::sync::atomic::Ordering::AcqRel),
            checkpointed_transport_timestamp,
            saved_transport_timestamp: checkpointed_transport_timestamp,
            observed_commit_version: None,
            content_report_backfill_done: None,
            #[cfg(test)]
            cursor_seal_probe: std::sync::Mutex::new(None),
            #[cfg(test)]
            fail_ingest_of: None,
            delivery_overflow_recovery_pending: open.delivery_overflow_recovery_pending,
            delivery_overflow_recovery_marker_token: None,
            delivery_spill: Default::default(),
            #[cfg(test)]
            force_event_group_projection_unavailable: false,
            #[cfg(test)]
            strict_quarantined_group_reads: false,
            #[cfg(test)]
            fail_drained_effect_checkpoints: false,
            #[cfg(test)]
            test_sent_push_gossip: Vec::new(),
            #[cfg(test)]
            test_push_device_can_fetch: None,
            #[cfg(test)]
            test_push_now_ms: None,
            #[cfg(test)]
            test_fail_push_announce_owed_write: false,
            pending_welcome_delivery_events: Vec::new(),
            announced_welcome_failures: HashSet::new(),
            announced_invite_deliveries: HashMap::new(),
            sibling_welcome_carriers: HashSet::new(),
            sibling_welcome_retirement_cursor: None,
            pending_superseded_change_events: Vec::new(),
            maintenance_failed_backlog: 0,
            unpublished_welcome_delivery: None,
            detached_welcome_waves: false,
            push_triggers: Box::default(),
            invite_plan_wake_due: false,
            started_welcome_waves: Vec::new(),
            pending_fanout_tail_hold: std::sync::Mutex::new(None),
            #[cfg(test)]
            fail_next_released_backfill_reload: false,
            #[cfg(test)]
            fail_next_terminal_recovery_retire: false,
            #[cfg(test)]
            fail_next_convergence_retry_advance: false,
            #[cfg(test)]
            fail_next_founding_invite_plan_persist: false,
            #[cfg(test)]
            fail_next_founding_sibling_claim: false,
            #[cfg(test)]
            test_fail_invite_plan_pre_batch_at_confirmed: None,
            #[cfg(test)]
            test_fail_invite_plan_stage_for_account_hex: None,
            recovery_seam_owed: None,
            post_join_advanced: false,
            post_join_wake_owed: false,
            key_package_lifecycle_changed: false,
            device_roster_changed_for_key_package: false,
            last_key_package_catch_up_state: None,
            maintenance_due_dirty_from_client: false,
            history_dispatch_changed: Default::default(),
            ratchet_tree_fetch_changed: Default::default(),
            ratchet_tree_receive: Box::default(),
            ratchet_tree_custody_changed: open.ratchet_tree_custody_changed,
            ratchet_tree_custody_in_flight: HashSet::new(),
            ratchet_tree_repair_failed_locators: HashMap::new(),
            backups_configured: None,
            encrypted_media_not_required_epochs: HashMap::new(),
            group_facts: Default::default(),
            checkpoint_route_refresh_recomputes: 0,
            device_pairing: Box::new(client::device_pairing::DevicePairing::new(
                open.pairing_inbox,
            )),
        };
        client.record_open_coverage_goals();
        // Initial access also restores durable backfill work, with or without
        // new releases, so open does not read the intent table twice.
        client.transport_receipts()?;
        // Reads only the durable terminal guards, never live group state, so it
        // runs on deferred opens too — and it must, because it is now the sole
        // reconciler for a disband whose live projection never completed.
        client.sweep_terminal_groups_from_guards();
        // Same durable-input rule as the terminal sweep: this reads stored
        // commit dispositions and stored tombstones, never live group state, so
        // it repairs a crash-lost branch-selection announcement on every open,
        // deferred ones included.
        client.reconcile_branch_selection_withdrawals();
        // Durable cancel replay reads only the account-dir sidecar and durable
        // storage tables, so it runs across eager, deferred, and Frozen opens
        // before any Welcome can be admitted. Keep open best-effort like the
        // neighboring repairs; Welcome ingest still enforces the cancel gate.
        if let Err(error) = client.reconcile_pending_device_link_cancel() {
            tracing::warn!(
                target: "marmot_app",
                method = "open_account",
                error_kind = error.privacy_safe_kind(),
                "could not reconcile pending device-link cancel at open; retrying later"
            );
        }
        if !defer_group_hydration {
            // These repairs read live group state. Deferred runtime opens run
            // them after the account worker's hydration pipeline instead.
            client.reconcile_hydrated_account_state()?;
            client.record_v5_baselines(marmot_forensics::v5::BaselineReason::Opened);
        } else if self.cursor_persistence() == CursorPersistence::Frozen {
            // Wake-collection runtimes (iOS NSE, notification actions) stay
            // lazily hydrated (0 user chats hydrated) while still reconciling
            // and naming the single hidden device group so sibling SelfRemove
            // holds and tagged commits remain intact.
            client.prepare_frozen_device_group();
            client.record_v5_baselines(marmot_forensics::v5::BaselineReason::Opened);
        }
        // Hosts read the notice list after open; later changes raise an event.
        client.take_history_notice_changes();
        client.sync_key_package_announcement_group()?;
        client.note_stored_device_group_removal();
        Ok(client)
    }

    async fn finish_client_open_network_maintenance(&self, client: &mut AppClient) {
        client
            .app
            .retire_cached_non_current_key_package(&client.state.label)
            .await;
        // Interactive onboarding owns the initial KeyPackage publication.
        if runtime::onboarding_defers_key_package_maintenance(self, &client.state.label) {
            return;
        }
        let paused = client.runtime.maintenance_is_paused();
        let mut deferred = false;
        if client
            .app
            .key_package_cutover_replacement_pending(&client.state.label)
        {
            let lifecycle_current = client
                .runtime
                .key_package_maintenance_status()
                .ok()
                .flatten()
                .and_then(|lifecycle| lifecycle.current_key_package)
                .and_then(|key_package| key_package_metadata(&key_package).ok())
                .is_some_and(|metadata| {
                    client
                        .app
                        .key_package_metadata_matches_current_support(&metadata)
                });
            if lifecycle_current {
                client
                    .app
                    .clear_key_package_cutover_replacement_pending(&client.state.label);
            } else if !paused {
                match client.publish_fresh_key_package_announced().await {
                    Ok(_) => tracing::info!(
                        target: "marmot_app::key_packages",
                        method = "finish_client_open_network_maintenance",
                        "published current key package replacement after strict cutover"
                    ),
                    Err(error) => tracing::warn!(
                        target: "marmot_app::key_packages",
                        method = "finish_client_open_network_maintenance",
                        error_kind = error.privacy_safe_kind(),
                        "deferred current key package replacement after strict cutover"
                    ),
                }
            } else {
                // Retry only an already-prepared, non-obsolete replacement
                // without authoring a new device-group announcement commit or
                // staging fresh private material while maintenance is paused.
                match client.runtime.publish_prepared_key_package().await {
                    Ok(Some(_)) => {
                        client.key_package_lifecycle_changed = true;
                        tracing::info!(
                            target: "marmot_app::key_packages",
                            method = "finish_client_open_network_maintenance",
                            "retried prepared key package replacement after strict cutover while paused"
                        );
                    }
                    Ok(None) => {
                        deferred = true;
                    }
                    Err(marmot_session::AccountError::KeyPackageAnnouncementPending) => {
                        deferred = true;
                        tracing::debug!(
                            target: "marmot_app::key_packages",
                            method = "finish_client_open_network_maintenance",
                            "deferred unannounced prepared key package replacement until resume"
                        );
                    }
                    Err(error) => {
                        client.key_package_lifecycle_changed = true;
                        let error = AppError::from(error);
                        tracing::warn!(
                            target: "marmot_app::key_packages",
                            method = "finish_client_open_network_maintenance",
                            error_kind = error.privacy_safe_kind(),
                            "deferred current key package replacement after strict cutover"
                        );
                    }
                }
            }
            if client
                .runtime
                .key_package_maintenance_status()
                .ok()
                .flatten()
                .and_then(|lifecycle| lifecycle.current_key_package)
                .and_then(|key_package| key_package_metadata(&key_package).ok())
                .is_some_and(|metadata| {
                    client
                        .app
                        .key_package_metadata_matches_current_support(&metadata)
                })
            {
                client
                    .app
                    .clear_key_package_cutover_replacement_pending(&client.state.label);
            } else if paused {
                deferred = true;
            }
        }
        // A generator revision is account-device state, independent of the
        // strict protocol-profile cutover markers, and so is a primary that
        // leaves out a suite the device now operates. Local-only/frozen opens
        // must not start network maintenance. Paused opens defer fresh
        // automatic KeyPackage preparation until maintenance resumes while
        // still allowing already-prepared publication retries.
        if self.cursor_persistence() == CursorPersistence::Advance {
            if !paused {
                let result = async {
                    if client.runtime.key_package_generation_upgrade_due()?
                        || client.runtime.primary_key_package_refresh_due_on_open()?
                    {
                        client.publish_fresh_key_package_announced().await?;
                    }
                    Ok::<_, AppError>(())
                }
                .await;
                if let Err(error) = result {
                    tracing::warn!(
                        target: "marmot_app::key_packages",
                        method = "finish_client_open_network_maintenance",
                        error_kind = error.privacy_safe_kind(),
                        "key package generator upgrade remains retryable"
                    );
                }
            } else if client
                .runtime
                .key_package_generation_upgrade_due()
                .unwrap_or(false)
                || client
                    .runtime
                    .primary_key_package_refresh_due_on_open()
                    .unwrap_or(false)
            {
                deferred = true;
            }
            // The secondary-suite KeyPackages go out with the primary rather
            // than on a later maintenance pass, so the device is reachable in
            // every suite it operates once its open returns. While paused, this
            // retries only already-prepared secondary replacements.
            deferred |= client
                .publish_missing_secondary_key_packages_for_open()
                .await;
        }
        client.open_network_maintenance_deferred = deferred;
    }

    /// Clear the account's durable setup journal and always wake its live
    /// worker to re-read maintenance due times and KeyPackage catch-up, even
    /// when secondary context-file cleanup fails after the primary setup-state
    /// file was already removed (mdk#3265).
    pub(crate) fn complete_account_setup_and_wake(
        &self,
        account_ref: &str,
        account_id_hex: &str,
    ) -> Result<(), AppError> {
        let result = self.account_home().complete_account_setup(account_ref);
        self.inner
            .device_group_wakes
            .maintenance_state_changed(account_id_hex);
        Ok(result?)
    }

    pub fn status(&self, label: &str) -> Result<AppStatus, AppError> {
        let account = self.ready_account(label)?;
        let state = self.load_state(label)?;
        let message_count = self
            .account_storage(label)?
            .app_storage()
            .app_message_count()?;
        Ok(AppStatus {
            account: state.label,
            account_id_hex: account.account_id_hex.clone(),
            transport: self.transport_label().to_owned(),
            group_count: state.groups.len(),
            message_count,
            projections: self.projection_status(label)?,
            groups: state.groups.into_vec(),
            seen_events: state.seen_events.len(),
            relay_lists: self
                .directory()
                .account_relay_list_status_for_account_id(&account.account_id_hex)?,
        })
    }

    /// Active Decision 7 expired external-ratchet-tree invite notices for
    /// `label`, naming each delivery's authenticated transport sender, after
    /// pruning notices past the 30-day retention window.
    pub fn expired_ratchet_tree_invites(
        &self,
        label: &str,
    ) -> Result<Vec<storage_sqlite::ExpiredRatchetTreeInvite>, AppError> {
        let storage = self.account_storage(label)?.app_storage();
        let cutoff = self.wall_now_seconds().saturating_sub(
            client::ratchet_tree_receive::RatchetTreeFetchBudgets::default()
                .max_hold_from_receipt_secs,
        );
        let _ = storage.prune_expired_ratchet_tree_invites(cutoff);
        Ok(storage.list_expired_ratchet_tree_invites(false)?)
    }

    /// Dismiss one Decision 7 expired external-ratchet-tree invite notice for
    /// `label`.
    pub fn dismiss_expired_ratchet_tree_invite(
        &self,
        label: &str,
        delivery_id_hex: &str,
    ) -> Result<bool, AppError> {
        let storage = self.account_storage(label)?.app_storage();
        Ok(storage.dismiss_expired_ratchet_tree_invite(delivery_id_hex)?)
    }

    pub async fn publish_account_relay_lists(
        &self,
        label: &str,
        bootstrap: AccountRelayListBootstrap,
    ) -> Result<AccountRelayListStatus, AppError> {
        self.publish_selected_account_relay_lists(
            label,
            bootstrap,
            &[
                NostrAccountRelayListKind::Nip65,
                NostrAccountRelayListKind::Inbox,
            ],
        )
        .await
    }

    /// Publish every generated-identity bootstrap record through one scoped
    /// operational relay batch. Once those records are acknowledged and cached,
    /// copy the public relay lists and profile to indexers in a second batch.
    pub(crate) async fn publish_generated_account_bootstrap(
        &self,
        label: &str,
        bootstrap: AccountRelayListBootstrap,
        profile: &UserProfileMetadata,
    ) -> Result<GeneratedAccountBootstrapPublication, AppError> {
        if bootstrap.default_relays.is_empty() {
            return Err(AppError::MissingDefaultRelays);
        }
        self.validate_account_relay_list_declarations(&bootstrap, None)?;
        let account = self.account_home().account(label)?;
        let _relay_list_edit = self
            .lock_account_relay_list_edit(&account.account_id_hex)
            .await;
        let signer = self.account_signer_for_summary(&account)?;
        let account_id = MemberId::new(hex::decode(&account.account_id_hex)?);
        // Relay lists and profile metadata are public directory records. Copy
        // those to indexers without advertising indexers as write relays or
        // routing the contact list and KeyPackage through them.
        let content_endpoints =
            self.outbox_endpoints(&account.account_id_hex, bootstrap.default_relays.clone());
        let endpoints = self.publish_route_including_requested(
            &account.account_id_hex,
            publish_endpoints_from_bootstrap(&bootstrap),
        );
        let declared_relays = bootstrap
            .default_relays
            .iter()
            .chain(&bootstrap.inbox_relays)
            .cloned()
            .collect::<Vec<_>>();
        let indexer_endpoints = self.public_indexer_publish_endpoints(
            &bootstrap.indexer_relays,
            &endpoints,
            &endpoints,
            &declared_relays,
        );

        let mut requests = Vec::with_capacity(4);
        let now = self.wall_now_seconds();
        for list_kind in [
            NostrAccountRelayListKind::Nip65,
            NostrAccountRelayListKind::Inbox,
        ] {
            let event = NostrAccountRelayListPublication {
                account_id: account_id.clone(),
                list_kind,
                relays: bootstrap.declared_relays(list_kind),
                publish_endpoints: endpoints.clone(),
            }
            .to_event()?;
            let event = NostrTransportEvent::new_unsigned_at(
                event.pubkey,
                event.kind,
                event.tags,
                event.content,
                now,
            );
            requests.push(NostrEventPublishRequest {
                endpoints: endpoints.clone(),
                event,
                required_acks: 1,
            });
        }
        requests.push(NostrEventPublishRequest {
            endpoints: content_endpoints.clone(),
            event: NostrTransportEvent::new_unsigned_at(
                account.account_id_hex.clone(),
                KIND_NOSTR_CONTACT_LIST,
                Vec::new(),
                String::new(),
                now,
            ),
            required_acks: 1,
        });
        requests.push(NostrEventPublishRequest {
            endpoints: content_endpoints.clone(),
            event: NostrTransportEvent::new_unsigned_at(
                account.account_id_hex.clone(),
                KIND_NOSTR_METADATA,
                Vec::new(),
                serde_json::to_string(&nostr_directory::profile_content_json(profile))?,
                now,
            ),
            required_acks: 1,
        });
        // Sign before sending so indexer copies and quorum completion carry
        // the exact events the operational relays acknowledged.
        let nostr_signer = signer.as_nostr_signer();
        for request in &mut requests {
            request.event = self
                .sign_replaceable_identity_event(label, nostr_signer.clone(), &request.event)
                .await?;
        }
        // Owe these exact lists to the route and to the relays the NIP-65
        // list advertises before any relay sees them; setup finishes only
        // once one advertised relay is seen serving both (mdk#4202).
        self.begin_relay_list_replication(
            label,
            requests[..2]
                .iter()
                .map(|request| request.event.clone())
                .collect(),
            &endpoints,
            &bootstrap.default_relays,
        )?;
        let relay_client = self.relay_client_for_account_id(&account.account_id_hex, nostr_signer);
        let record_kinds = [
            "NIP-65 relay list",
            "inbox relay list",
            "contact list",
            "profile metadata",
        ];
        let batch = relay_client
            .publish_events_for_account_with_timings(&account_id, &requests)
            .await;
        let outcomes = batch.outcomes;
        if outcomes.len() != requests.len() {
            return Err(AppError::Publish(format!(
                "account bootstrap returned {} outcomes for {} records",
                outcomes.len(),
                requests.len()
            )));
        }
        if batch.request_durations.len() != requests.len() {
            return Err(AppError::Publish(format!(
                "account bootstrap returned {} timings for {} records",
                batch.request_durations.len(),
                requests.len()
            )));
        }
        let relay_and_follow_duration = batch.request_durations[..3]
            .iter()
            .copied()
            .max()
            .unwrap_or_default();
        let default_profile_duration = batch.request_durations[3];
        self.complete_published_batch(
            QuorumCancelledDelivery::new(relay_client.clone(), account_id.clone()),
            &requests,
            outcomes,
            |index| {
                format!(
                    "relay acknowledged zero events for bootstrap record {}",
                    record_kinds[index]
                )
            },
        )
        .into_iter()
        .collect::<Result<(), _>>()?;
        let mut status = AccountRelayListStatus {
            complete: false,
            missing: Vec::new(),
            default_relays: Vec::new(),
            bootstrap_relays: endpoint_strings(&endpoints),
            nip65: bootstrap.published_nip65(&requests[0].event, None),
            inbox: bootstrap.published_inbox(&requests[1].event),
        };
        status.refresh();
        self.directory()
            .remember_directory_relay_lists(&account.account_id_hex, &status)?;
        let follow_list_created_at = requests
            .iter()
            .find(|request| request.event.kind == nostr_directory::KIND_NOSTR_CONTACT_LIST)
            .map_or(0, |request| request.event.created_at);
        self.directory()
            .remember_directory_follow_edges_for_search(
                &account.account_id_hex,
                &nostr_directory::FetchedFollowList {
                    follows: Vec::new(),
                    source_relays: endpoint_strings(&content_endpoints),
                    created_at: follow_list_created_at,
                },
            )?;
        // Cache the signed kind-0 timestamp: retries can author it ahead of the
        // clock, and a reopened app recovers its timestamp floor from here.
        let mut profile = profile.clone();
        if let Some(request) = requests
            .iter()
            .find(|request| request.event.kind == KIND_NOSTR_METADATA)
        {
            profile.created_at = request.event.created_at;
        }
        self.directory()
            .remember_directory_profile(&account.account_id_hex, &profile)?;
        let indexer_events = requests
            .into_iter()
            .filter(|request| request.event.kind != KIND_NOSTR_CONTACT_LIST)
            .map(|request| request.event)
            .collect();
        Ok(GeneratedAccountBootstrapPublication {
            status,
            relay_and_follow_duration,
            default_profile_duration,
            indexer_copy: PublicIndexerCopy::new(
                relay_client,
                account_id,
                indexer_events,
                indexer_endpoints,
            ),
            profile,
        })
    }

    /// Rebuild replaceable public directory records after a confirmed setup
    /// phase is resumed. This does not republish the operational bootstrap.
    pub(crate) async fn prepare_generated_account_indexer_copy(
        &self,
        label: &str,
        status: &AccountRelayListStatus,
        profile: &UserProfileMetadata,
        indexer_relays: &[TransportEndpoint],
    ) -> Result<Option<PublicIndexerCopy>, AppError> {
        let operational = transport_endpoints(&status.bootstrap_relays);
        let declared = status
            .nip65
            .relays
            .iter()
            .chain(&status.nip65.read_relays)
            .chain(&status.nip65.write_relays)
            .chain(&status.inbox.relays)
            .chain(&status.default_relays)
            .cloned()
            .map(TransportEndpoint)
            .collect::<Vec<_>>();
        let indexers = self.public_indexer_publish_endpoints(
            indexer_relays,
            &operational,
            &operational,
            &declared,
        );
        if indexers.is_empty() {
            return Ok(None);
        }
        let account = self.account_home().account(label)?;
        let signer = self.account_signer_for_summary(&account)?;
        let nostr_signer = signer.as_nostr_signer();
        let account_id = MemberId::new(hex::decode(&account.account_id_hex)?);
        let mut events = Vec::with_capacity(3);
        // Copy the exact lists generated setup recorded (mdk#4202): lists
        // signed again from the cache could supersede a newer declaration.
        // Without a record (a setup from before it), sign them as before.
        let now = self.wall_now_seconds();
        if let Some(recorded) = self.recorded_relay_lists(label)? {
            events.extend(recorded);
        } else {
            let nip65_event = NostrNip65RelayListPublication {
                account_id: account_id.clone(),
                relays: nip65_relay_set_from_state(&status.nip65),
                publish_endpoints: operational.clone(),
            }
            .to_event()?;
            let nip65_event = NostrTransportEvent::new_unsigned_at(
                nip65_event.pubkey,
                nip65_event.kind,
                nip65_event.tags,
                nip65_event.content,
                now,
            );
            events.push(
                self.sign_replaceable_identity_event(label, nostr_signer.clone(), &nip65_event)
                    .await?,
            );
            let inbox_event = NostrAccountRelayListPublication {
                account_id: account_id.clone(),
                list_kind: NostrAccountRelayListKind::Inbox,
                relays: transport_endpoints(&status.inbox.relays),
                publish_endpoints: operational,
            }
            .to_event()?;
            let inbox_event = NostrTransportEvent::new_unsigned_at(
                inbox_event.pubkey,
                inbox_event.kind,
                inbox_event.tags,
                inbox_event.content,
                now,
            );
            events.push(
                self.sign_replaceable_identity_event(label, nostr_signer.clone(), &inbox_event)
                    .await?,
            );
        }
        let profile_event = NostrTransportEvent::new_unsigned_at(
            account.account_id_hex.clone(),
            KIND_NOSTR_METADATA,
            Vec::new(),
            serde_json::to_string(&nostr_directory::profile_content_json(profile))?,
            now,
        );
        events.push(
            self.sign_replaceable_identity_event(label, nostr_signer.clone(), &profile_event)
                .await?,
        );
        let relay_client = self.relay_client_for_account_id(&account.account_id_hex, nostr_signer);
        Ok(PublicIndexerCopy::new(
            relay_client,
            account_id,
            events,
            indexers,
        ))
    }

    pub async fn publish_missing_account_relay_lists(
        &self,
        label: &str,
        bootstrap: AccountRelayListBootstrap,
    ) -> Result<AccountRelayListStatus, AppError> {
        let current = self.account_relay_list_status(label)?;
        self.publish_missing_account_relay_lists_from_status(label, bootstrap, current)
            .await
    }

    pub async fn publish_missing_account_relay_lists_from_status(
        &self,
        label: &str,
        bootstrap: AccountRelayListBootstrap,
        current: AccountRelayListStatus,
    ) -> Result<AccountRelayListStatus, AppError> {
        let missing = current
            .missing
            .iter()
            .map(|kind| match kind {
                MissingRelayListKind::Nip65 => NostrAccountRelayListKind::Nip65,
                MissingRelayListKind::Inbox => NostrAccountRelayListKind::Inbox,
            })
            .collect::<Vec<_>>();
        if missing.is_empty() {
            return Ok(current);
        }
        self.publish_selected_account_relay_lists(label, bootstrap, &missing)
            .await
    }

    /// Give a local account both relay lists before a KeyPackage publish.
    ///
    /// Both lists are replaceable, so a publish replaces whatever the identity
    /// already published. An identity imported offline has no cached copy, and
    /// a kind 10002 with no write relay counts as missing, so an incomplete
    /// cache is not absence: read the published lists first and adopt what the
    /// read finds (it caches them). Publish the app's relays only for a list
    /// that a complete read of those relays, and of the outboxes they
    /// advertise, proves absent. An incomplete read or a published list with
    /// no usable relay publishes nothing and fails (mdk#2550). An account
    /// restricted to its selected relays fails without the read.
    async fn ensure_local_account_relay_lists(
        &self,
        label: &str,
    ) -> Result<AccountRelayListStatus, AppError> {
        let account = self.account_home().account(label)?;
        // Read the journal before the projection. Setup clears it only after
        // its bootstrap has projected the chosen lists, so once it is gone the
        // status read below already reflects them.
        let setup_owns_relay_lists = self
            .account_home()
            .account_setup_state(&account.label)?
            .is_some_and(|state| state.kind == AccountSetupKind::GeneratedIdentity);
        let status = self
            .directory()
            .account_relay_list_status_for_account_id(&account.account_id_hex)?;
        if status.complete {
            return Ok(status);
        }
        if setup_owns_relay_lists {
            // An open generated setup publishes the relays the user chose in
            // its bootstrap batch, and runtime start resumes it. The app's
            // relays published here would stay advertised as this account's
            // write and inbox relays wherever that batch never lands
            // (mdk#2359).
            return Ok(status);
        }
        let default_relays = self.relay_endpoints();
        // The user of a restricted account selected none of the app's relays,
        // for a lookup or for a new list.
        if default_relays.is_empty() || self.account_selected_relays_only(label)? {
            return Err(AppError::MissingRelayLists(status.missing));
        }
        // Fails with `DirectoryLookupIncomplete` or `MissingRelayLists` rather
        // than report a kind as missing that the read did not prove absent.
        let published = self
            .directory()
            .resolve_account_relay_list_status_for_account_id(
                &account.account_id_hex,
                default_relays.clone(),
            )
            .await?;
        // The user can restrict the account while the read runs.
        if !published.complete && self.account_selected_relays_only(label)? {
            return Err(AppError::MissingRelayLists(published.missing));
        }
        self.publish_missing_account_relay_lists_from_status(
            label,
            AccountRelayListBootstrap::new(default_relays.clone(), default_relays),
            published,
        )
        .await
    }

    pub async fn publish_account_relay_list_kind(
        &self,
        label: &str,
        list_kind: &str,
        relays: Vec<TransportEndpoint>,
        bootstrap_relays: Vec<TransportEndpoint>,
    ) -> Result<AccountRelayListStatus, AppError> {
        let list_kind = match list_kind {
            "nip65" => NostrAccountRelayListKind::Nip65,
            "inbox" => NostrAccountRelayListKind::Inbox,
            other => {
                return Err(AppError::RelayDirectory(format!(
                    "unsupported relay list type: {other}"
                )));
            }
        };
        self.publish_selected_account_relay_lists(
            label,
            AccountRelayListBootstrap::new(relays, bootstrap_relays),
            &[list_kind],
        )
        .await
    }

    /// Return every declared NIP-65 relay for backward-compatible list editing.
    ///
    /// Routing code must use `AccountRelayListStatus::nip65.relays`, which is
    /// the write-capable subset. Returning the union here keeps the established
    /// getter -> edit -> setter flow from deleting read-only entries. Because
    /// this faithfully returns published data, it can include retired or unsafe
    /// endpoints; clients must classify the result and remove every non-allowed
    /// entry before passing an edited list to a setter.
    pub fn account_nip65_relays(&self, label: &str) -> Result<Vec<String>, AppError> {
        let state = self.account_relay_list_status(label)?.nip65;
        let relay_set = nip65_relay_set_from_state(&state);
        let mut relays = relay_set
            .read_relays
            .into_iter()
            .map(|endpoint| endpoint.0)
            .collect::<Vec<_>>();
        push_unique_strings(
            &mut relays,
            relay_set
                .write_relays
                .into_iter()
                .map(|endpoint| endpoint.0),
        );
        Ok(relays)
    }

    /// Return the published inbox list without hiding retired entries.
    ///
    /// Clients must classify the result and remove every non-allowed entry
    /// before passing an edited list to [`Self::set_account_inbox_relays`].
    pub fn account_inbox_relays(&self, label: &str) -> Result<Vec<String>, AppError> {
        Ok(self.account_relay_list_status(label)?.inbox.relays)
    }

    pub async fn set_account_nip65_relays(
        &self,
        label: &str,
        relays: Vec<TransportEndpoint>,
        bootstrap_relays: Vec<TransportEndpoint>,
    ) -> Result<AccountRelayListStatus, AppError> {
        self.set_account_nip65_relays_with_indexers(label, relays, bootstrap_relays, Vec::new())
            .await
    }

    pub(crate) async fn lock_account_relay_list_edit(
        &self,
        account_id_hex: &str,
    ) -> tokio::sync::OwnedMutexGuard<()> {
        let lock = {
            let mut locks = self
                .inner
                .relay_list_edit_locks
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            locks.entry(account_id_hex.to_owned()).or_default().clone()
        };
        lock.lock_owned().await
    }

    pub(crate) fn record_acknowledged_relay_list_head(&self, event: &NostrTransportEvent) {
        if event.kind != KIND_MARMOT_INBOX_RELAY_LIST && event.kind != KIND_NIP65_RELAY_LIST {
            return;
        }
        let mut heads = self
            .inner
            .acknowledged_relay_list_heads
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let key = (event.pubkey.to_ascii_lowercase(), event.kind);
        if heads
            .get(&key)
            .is_none_or(|(created_at, id)| event.version() > EventVersion::new(*created_at, id))
        {
            heads.insert(key, (event.created_at, event.id.clone()));
        }
    }

    pub(crate) fn proposal_superseded_by_acknowledged_head(
        &self,
        account_id_hex: &str,
        proposal: &RelayRepairProposal,
    ) -> bool {
        let heads = self
            .inner
            .acknowledged_relay_list_heads
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let account_key = account_id_hex.to_ascii_lowercase();
        let superseded = |kind: u64, base_ts: Option<u64>, base_id: Option<&str>| -> bool {
            let Some((ack_ts, ack_id)) = heads.get(&(account_key.clone(), kind)) else {
                return false;
            };
            let base_ts = base_ts.unwrap_or(0);
            *ack_ts > base_ts || (*ack_ts == base_ts && base_id != Some(ack_id.as_str()))
        };
        let check_inbox = proposal.scope != RelayRepairScope::Nip65Only;
        let check_nip65 = proposal.scope != RelayRepairScope::InboxOnly;
        (check_inbox
            && superseded(
                KIND_MARMOT_INBOX_RELAY_LIST,
                proposal.base_inbox_created_at,
                proposal.base_inbox_event_id.as_deref(),
            ))
            || (check_nip65
                && superseded(
                    KIND_NIP65_RELAY_LIST,
                    proposal.base_nip65_created_at,
                    proposal.base_nip65_event_id.as_deref(),
                ))
    }

    pub async fn set_account_nip65_relays_with_indexers(
        &self,
        label: &str,
        relays: Vec<TransportEndpoint>,
        bootstrap_relays: Vec<TransportEndpoint>,
        indexer_relays: Vec<TransportEndpoint>,
    ) -> Result<AccountRelayListStatus, AppError> {
        let account = self.account_home().account(label)?;
        let _edit_guard = self
            .lock_account_relay_list_edit(&account.account_id_hex)
            .await;
        let current = self.account_relay_list_status(label)?.nip65;
        let relay_set = nip65_relay_set_preserving_roles(&current, relays);
        let relay_set = NostrNip65RelaySet {
            read_relays: unique_transport_endpoints(relay_set.read_relays),
            write_relays: unique_transport_endpoints(relay_set.write_relays),
        };
        self.publish_selected_account_relay_lists_with_nip65_locked(
            label,
            AccountRelayListBootstrap::new(relay_set.write_relays.clone(), bootstrap_relays)
                .with_indexer_relays(indexer_relays),
            &[NostrAccountRelayListKind::Nip65],
            Some(&relay_set),
        )
        .await
    }

    /// Replace the account's NIP-65 list while preserving explicit relay
    /// directions in the published kind-10002 event.
    pub async fn publish_account_nip65_relay_set(
        &self,
        label: &str,
        read_relays: Vec<TransportEndpoint>,
        write_relays: Vec<TransportEndpoint>,
        bootstrap_relays: Vec<TransportEndpoint>,
    ) -> Result<AccountRelayListStatus, AppError> {
        self.publish_account_nip65_relay_set_with_indexers(
            label,
            read_relays,
            write_relays,
            bootstrap_relays,
            Vec::new(),
        )
        .await
    }

    pub async fn publish_account_nip65_relay_set_with_indexers(
        &self,
        label: &str,
        read_relays: Vec<TransportEndpoint>,
        write_relays: Vec<TransportEndpoint>,
        bootstrap_relays: Vec<TransportEndpoint>,
        indexer_relays: Vec<TransportEndpoint>,
    ) -> Result<AccountRelayListStatus, AppError> {
        let relay_set = NostrNip65RelaySet {
            read_relays: unique_transport_endpoints(read_relays),
            write_relays: unique_transport_endpoints(write_relays),
        };
        self.publish_selected_account_relay_lists_with_nip65(
            label,
            AccountRelayListBootstrap::new(relay_set.write_relays.clone(), bootstrap_relays)
                .with_indexer_relays(indexer_relays),
            &[NostrAccountRelayListKind::Nip65],
            Some(&relay_set),
        )
        .await
    }

    pub async fn set_account_inbox_relays(
        &self,
        label: &str,
        relays: Vec<TransportEndpoint>,
        bootstrap_relays: Vec<TransportEndpoint>,
    ) -> Result<AccountRelayListStatus, AppError> {
        self.set_account_inbox_relays_with_indexers(label, relays, bootstrap_relays, Vec::new())
            .await
    }

    pub async fn set_account_inbox_relays_with_indexers(
        &self,
        label: &str,
        relays: Vec<TransportEndpoint>,
        bootstrap_relays: Vec<TransportEndpoint>,
        indexer_relays: Vec<TransportEndpoint>,
    ) -> Result<AccountRelayListStatus, AppError> {
        self.publish_selected_account_relay_lists(
            label,
            AccountRelayListBootstrap::new(relays, bootstrap_relays)
                .with_indexer_relays(indexer_relays),
            &[NostrAccountRelayListKind::Inbox],
        )
        .await
    }

    async fn publish_selected_account_relay_lists(
        &self,
        label: &str,
        bootstrap: AccountRelayListBootstrap,
        list_kinds: &[NostrAccountRelayListKind],
    ) -> Result<AccountRelayListStatus, AppError> {
        self.publish_selected_account_relay_lists_with_nip65(label, bootstrap, list_kinds, None)
            .await
    }

    async fn publish_selected_account_relay_lists_with_nip65(
        &self,
        label: &str,
        bootstrap: AccountRelayListBootstrap,
        list_kinds: &[NostrAccountRelayListKind],
        nip65_relay_set: Option<&NostrNip65RelaySet>,
    ) -> Result<AccountRelayListStatus, AppError> {
        let has_directional_nip65_relays = nip65_relay_set.is_some_and(|relays| {
            !relays.read_relays.is_empty() || !relays.write_relays.is_empty()
        });
        if bootstrap.default_relays.is_empty() && !has_directional_nip65_relays {
            return Err(AppError::MissingDefaultRelays);
        }
        self.validate_account_relay_list_declarations(&bootstrap, nip65_relay_set)?;
        let account = self.account_home().account(label)?;
        let _edit_guard = self
            .lock_account_relay_list_edit(&account.account_id_hex)
            .await;
        self.publish_selected_account_relay_lists_with_nip65_locked(
            label,
            bootstrap,
            list_kinds,
            nip65_relay_set,
        )
        .await
    }

    async fn publish_selected_account_relay_lists_with_nip65_locked(
        &self,
        label: &str,
        bootstrap: AccountRelayListBootstrap,
        list_kinds: &[NostrAccountRelayListKind],
        nip65_relay_set: Option<&NostrNip65RelaySet>,
    ) -> Result<AccountRelayListStatus, AppError> {
        let has_directional_nip65_relays = nip65_relay_set.is_some_and(|relays| {
            !relays.read_relays.is_empty() || !relays.write_relays.is_empty()
        });
        if bootstrap.default_relays.is_empty() && !has_directional_nip65_relays {
            return Err(AppError::MissingDefaultRelays);
        }
        self.validate_account_relay_list_declarations(&bootstrap, nip65_relay_set)?;
        let account = self.account_home().account(label)?;
        let signer = self.account_signer_for_summary(&account)?;
        let account_id = MemberId::new(hex::decode(&account.account_id_hex)?);
        let account_id_hex = account.account_id_hex;
        // Outbox routing: publish relay-list events to the account's own NIP-65
        // write relays; fall back to the bootstrap/seed relays on first publish
        // (no NIP-65 yet). The declared list (content) is `default_relays`, but
        // the relays we publish *through* must be reachable — the account's own
        // relays or the seed, never the (possibly not-yet-reachable) declared set.
        //
        // We then UNION in the caller's explicitly-requested publish endpoints.
        // Without this, a republish/set that *adds* a relay can never reach that
        // new relay: `outbox_endpoints` returns the existing (narrower) NIP-65
        // outbox and drops the requested set entirely, so the updated list only
        // ever lands on the relays you were already on. Unioning means an
        // explicit republish reaches both your old relays (so they update) and
        // the newly-declared ones (so they learn about you for the first time).
        let requested_endpoints = publish_endpoints_from_bootstrap(&bootstrap);
        let endpoints =
            self.publish_route_including_requested(&account_id_hex, requested_endpoints.clone());
        let declared_relays = bootstrap
            .default_relays
            .iter()
            .chain(&bootstrap.inbox_relays)
            .chain(
                nip65_relay_set
                    .into_iter()
                    .flat_map(|relays| relays.read_relays.iter().chain(&relays.write_relays)),
            )
            .cloned()
            .collect::<Vec<_>>();
        let indexer_endpoints = self.public_indexer_publish_endpoints(
            &bootstrap.indexer_relays,
            &endpoints,
            &requested_endpoints,
            &declared_relays,
        );
        let nostr_signer = signer.as_nostr_signer();
        let relay_client = self.relay_client_for_account_id(&account_id_hex, nostr_signer.clone());
        let mut requests = Vec::with_capacity(list_kinds.len());
        let now = self.wall_now_seconds();
        for list_kind in list_kinds {
            let event = if *list_kind == NostrAccountRelayListKind::Nip65
                && let Some(relays) = nip65_relay_set
            {
                NostrNip65RelayListPublication {
                    account_id: account_id.clone(),
                    relays: relays.clone(),
                    publish_endpoints: endpoints.clone(),
                }
                .to_event()?
            } else {
                NostrAccountRelayListPublication {
                    account_id: account_id.clone(),
                    list_kind: *list_kind,
                    relays: bootstrap.declared_relays(*list_kind),
                    publish_endpoints: endpoints.clone(),
                }
                .to_event()?
            };
            let event = NostrTransportEvent::new_unsigned_at(
                event.pubkey,
                event.kind,
                event.tags,
                event.content,
                now,
            );
            requests.push(NostrEventPublishRequest {
                endpoints: endpoints.clone(),
                event,
                required_acks: 1,
            });
        }
        // Sign before sending so indexer copies and quorum completion carry
        // the exact events the operational relays acknowledged.
        for request in &mut requests {
            request.event = self
                .sign_replaceable_identity_event(label, nostr_signer.clone(), &request.event)
                .await?;
        }
        let outcomes = relay_client
            .publish_events_for_account(&account_id, &requests)
            .await;
        if outcomes.len() != requests.len() {
            return Err(AppError::Publish(
                "relay-list publication returned incomplete outcomes".into(),
            ));
        }
        self.complete_published_batch(
            QuorumCancelledDelivery::new(relay_client.clone(), account_id.clone()),
            &requests,
            outcomes,
            |_| "relay acknowledged zero account relay-list events".to_owned(),
        )
        .into_iter()
        .collect::<Result<(), _>>()?;

        // The signed replaceable events above are the authoritative effect of
        // this operation. Persist their declared state directly after every
        // event has an acknowledgement; synchronously querying the same relays
        // again adds no confirmation strength and used to turn a post-success
        // read outage into account-setup rollback (mdk#1436).
        let mut status = self
            .directory()
            .account_relay_list_status_for_account_id(&account_id_hex)?;
        for (list_kind, request) in list_kinds.iter().zip(&requests) {
            match list_kind {
                NostrAccountRelayListKind::Nip65 => {
                    status.nip65 = bootstrap.published_nip65(&request.event, nip65_relay_set);
                }
                NostrAccountRelayListKind::Inbox => {
                    status.inbox = bootstrap.published_inbox(&request.event);
                }
            }
        }
        push_unique_strings(
            &mut status.bootstrap_relays,
            endpoints.iter().map(|endpoint| endpoint.0.clone()),
        );
        status.refresh();
        self.directory()
            .remember_directory_relay_lists(&account_id_hex, &status)?;
        let indexer_events = requests.into_iter().map(|request| request.event).collect();
        if let Some(copy) =
            PublicIndexerCopy::new(relay_client, account_id, indexer_events, indexer_endpoints)
        {
            self.spawn_public_indexer_copy(copy);
        }
        Ok(status)
    }

    /// Completes a batch that was already sent, with one result per record in
    /// order. An acknowledged record is completed even when another one fails.
    fn complete_published_batch(
        &self,
        mut completion: QuorumCancelledDelivery,
        requests: &[NostrEventPublishRequest],
        outcomes: Vec<
            Result<
                transport_nostr_adapter::NostrPublishOutcome,
                cgka_traits::TransportAdapterError,
            >,
        >,
        no_ack: impl Fn(usize) -> String,
    ) -> Vec<Result<(), AppError>> {
        let results = outcomes
            .into_iter()
            .zip(requests)
            .enumerate()
            .map(|(index, (outcome, request))| match outcome {
                Ok(outcome) if !outcome.accepted.is_empty() => {
                    self.record_acknowledged_relay_list_head(&request.event);
                    completion.add(&request.event, &request.endpoints, &outcome);
                    Ok(())
                }
                Ok(_) => Err(AppError::Publish(no_ack(index))),
                Err(error) => Err(error.into()),
            })
            .collect();
        self.spawn_quorum_cancelled_delivery(completion);
        results
    }

    /// Validate caller-owned relay-list declarations without applying the dial
    /// route's aggregate endpoint cap to the published list itself. Validating
    /// one entry at a time retains the exact retired/invalid/unsafe policy while
    /// the separately constructed publication route remains capped normally.
    fn validate_account_relay_list_declarations(
        &self,
        bootstrap: &AccountRelayListBootstrap,
        nip65_relay_set: Option<&NostrNip65RelaySet>,
    ) -> Result<(), AppError> {
        let validate = |endpoints: &[TransportEndpoint], context: &str| -> Result<(), AppError> {
            for endpoint in endpoints {
                self.inner
                    .relay_plane
                    .sanitize_relay_endpoints(vec![endpoint.clone()], context)
                    .map_err(AppError::RelayDirectory)?;
            }
            Ok(())
        };
        if let Some(relays) = nip65_relay_set {
            validate(&relays.read_relays, "account NIP-65 read-relay declaration")?;
            validate(
                &relays.write_relays,
                "account NIP-65 write-relay declaration",
            )?;
        }
        validate(&bootstrap.default_relays, "account relay-list declaration")?;
        validate(
            &bootstrap.inbox_relays,
            "account inbox relay-list declaration",
        )?;
        validate(
            &bootstrap.bootstrap_relays,
            "account relay-list publication",
        )
    }

    /// Outbox routing for account-scoped events. Prefers the safe subset of the
    /// account's declared NIP-65 write relays (read from the local relay-list
    /// cache, no network), so e.g. republishing your relay lists / profile goes
    /// to *your* relays rather than whatever defaults the caller passed. Falls
    /// back to `fallback` when the account has no usable NIP-65 relay. Filtering
    /// here affects only the operation's route; it does not rewrite the cached
    /// or published relay list.
    fn outbox_endpoints(
        &self,
        account_id_hex: &str,
        fallback: Vec<TransportEndpoint>,
    ) -> Vec<TransportEndpoint> {
        let nip65 = self
            .directory()
            .account_relay_list_status_for_account_id(account_id_hex)
            .map(|status| status.nip65.relays)
            .unwrap_or_default();
        let safe = self.retain_safe_discovered_endpoints(
            nip65.into_iter().map(TransportEndpoint).collect(),
            "local account outbox routing",
        );
        if safe.is_empty() { fallback } else { safe }
    }

    /// Preserve the account's existing outbox route while ensuring every
    /// explicitly requested publication endpoint is reached at least once.
    fn publish_route_including_requested(
        &self,
        account_id_hex: &str,
        requested: Vec<TransportEndpoint>,
    ) -> Vec<TransportEndpoint> {
        let mut endpoints = self.outbox_endpoints(account_id_hex, requested.clone());
        for endpoint in requested {
            if !endpoints.iter().any(|existing| existing.0 == endpoint.0) {
                endpoints.push(endpoint);
            }
        }
        endpoints
    }

    fn public_indexer_publish_endpoints(
        &self,
        indexer_relays: &[TransportEndpoint],
        operational_relays: &[TransportEndpoint],
        publication_relays: &[TransportEndpoint],
        declared_relays: &[TransportEndpoint],
    ) -> Vec<TransportEndpoint> {
        // Development identities may intentionally use loopback relays. Keep
        // their public discovery reads, but never export their records. A
        // previous outbox can remain on the delivery route during a relay-list
        // edit; only this publication's requested route and declaration decide
        // whether the replacement record is public.
        if publication_relays
            .iter()
            .chain(declared_relays)
            .any(|endpoint| {
                url::Url::parse(endpoint.as_str()).ok().is_some_and(|url| {
                    url.host()
                        .is_some_and(cgka_traits::app_components::is_loopback_host)
                })
            })
        {
            return Vec::new();
        }
        let operational = self.retain_safe_discovered_endpoints(
            operational_relays.to_vec(),
            "public directory operational route",
        );
        let mut indexers = self.retain_safe_discovered_endpoints(
            indexer_relays.to_vec(),
            "public directory publication",
        );
        indexers.retain(|endpoint| !operational.contains(endpoint));
        indexers
    }

    pub(crate) fn spawn_public_indexer_copy(&self, copy: PublicIndexerCopy) {
        let account_id_hex = hex::encode(copy.account_id.as_slice());
        let app = self.clone();
        self.spawn_account_publication_copy(account_id_hex.clone(), async move {
            // Read when the copy starts: the choice can change while it waits.
            let allowed = app.account_allows_public_indexers(&account_id_hex);
            drop(app);
            if allowed {
                copy.run().await;
            }
        });
    }

    /// Return the current cached or persisted replaceable-record timestamp
    /// floor for `(pubkey, kind)` without mutating it.
    pub(crate) fn replaceable_identity_floor(
        &self,
        account_ref: &str,
        pubkey: &str,
        kind: u64,
    ) -> Result<u64, AppError> {
        let latest = self
            .inner
            .replaceable_identity_created_at
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let key = (pubkey.to_owned(), kind);
        self.read_replaceable_identity_floor_locked(&latest, account_ref, &key)
    }

    /// Reserve a monotonic `created_at` and sign a replaceable identity event
    /// without adopting it into `relay_list_replication` until publication
    /// succeeds, preserving typed external-signer errors (`ExternalSignerRejected`,
    /// etc.) instead of collapsing them to a generic publish error.
    pub(crate) async fn sign_replaceable_identity_event_unadopted(
        &self,
        account_ref: &str,
        signer: Arc<dyn transport_nostr_peeler::MarmotNostrSigner>,
        event: &NostrTransportEvent,
    ) -> Result<NostrTransportEvent, AppError> {
        let created_at = match self.reserve_replaceable_identity_created_at_within(
            account_ref,
            event,
            u64::MAX,
        )? {
            Ok(created_at) | Err(created_at) => created_at,
        };
        let unsigned = NostrTransportEvent::new_unsigned_at(
            event.pubkey.clone(),
            event.kind,
            event.tags.clone(),
            event.content.clone(),
            created_at,
        );
        transport_nostr_adapter::sign_transport_event_for_publish(signer, &unsigned)
            .await
            .map_err(AppError::from)
    }

    /// Sign a replaceable identity record (kind 0, kind 3, relay lists) with a
    /// `created_at` strictly after the previous version authored for the same
    /// account and kind, here or, as far as the directory knows, elsewhere.
    /// Relays keep the lower event id on a timestamp tie, so a same-second
    /// older version delivered late by quorum completion could otherwise
    /// replace a newer save. The floor is persisted before signing, so it
    /// survives a restart even when the publication then fails.
    pub(crate) async fn sign_replaceable_identity_event(
        &self,
        account_ref: &str,
        signer: Arc<dyn transport_nostr_peeler::MarmotNostrSigner>,
        event: &NostrTransportEvent,
    ) -> Result<NostrTransportEvent, AppError> {
        let created_at = match self.reserve_replaceable_identity_created_at_within(
            account_ref,
            event,
            u64::MAX,
        )? {
            Ok(created_at) | Err(created_at) => created_at,
        };
        let signed = sign_replaceable_identity_event_at(signer, event, created_at).await?;
        self.adopt_relay_list_replication_event(account_ref, &signed)?;
        Ok(signed)
    }

    /// Sign a replaceable identity event only if the effective timestamp
    /// (`max(event.created_at, floor + 1)`) does not exceed `max_created_at`.
    /// When exceeded, refuses without advancing the persisted floor or calling
    /// the signer.
    pub(crate) async fn sign_replaceable_identity_event_bounded(
        &self,
        account_ref: &str,
        signer: Arc<dyn transport_nostr_peeler::MarmotNostrSigner>,
        event: &NostrTransportEvent,
        max_created_at: u64,
        on_exceeded: impl FnOnce(u64) -> AppError,
    ) -> Result<NostrTransportEvent, AppError> {
        let created_at = self
            .reserve_replaceable_identity_created_at_within(account_ref, event, max_created_at)?
            .map_err(on_exceeded)?;
        let signed = sign_replaceable_identity_event_at(signer, event, created_at).await?;
        self.adopt_relay_list_replication_event(account_ref, &signed)?;
        Ok(signed)
    }

    fn read_replaceable_identity_floor_locked(
        &self,
        latest: &std::collections::HashMap<(String, u64), u64>,
        account_ref: &str,
        key: &(String, u64),
    ) -> Result<u64, AppError> {
        match latest.get(key) {
            Some(floor) => Ok(*floor),
            None => Ok(self
                .account_home()
                .replaceable_record_floors(account_ref)?
                .get(&key.1)
                .copied()
                .unwrap_or(0)),
        }
    }

    /// `created_at` of the newest version of this record that the directory
    /// holds, whichever device or app wrote it. One dated beyond the
    /// directory's future limit does not count, as for every reader.
    fn newest_seen_version(&self, account_id_hex: &str, kind: u64) -> Result<u64, AppError> {
        let version_held: fn(UserDirectoryRecord) -> u64 = match kind {
            // Follow lists are also held for accounts without an entry.
            KIND_NOSTR_CONTACT_LIST => {
                return Ok(self
                    .directory()
                    .latest_follow_list_created_at_for_account_id(account_id_hex)?);
            }
            KIND_NOSTR_METADATA => |entry| entry.profile.map_or(0, |profile| profile.created_at),
            KIND_NIP65_RELAY_LIST => |entry| entry.relay_lists.nip65.created_at,
            KIND_MARMOT_INBOX_RELAY_LIST => |entry| entry.relay_lists.inbox.created_at,
            // The directory holds no other kind.
            _ => return Ok(0),
        };
        let created_at = self
            .directory()
            .directory_entry_for_account_id(account_id_hex)?
            .map_or(0, version_held);
        Ok(self.bounded_seen_version(created_at))
    }

    /// `created_at` of a version the directory holds, or 0 if it is dated
    /// beyond the directory's future limit.
    fn bounded_seen_version(&self, created_at: u64) -> u64 {
        let limit = self
            .wall_now_seconds()
            .saturating_add(self.inner.config.directory_max_future_skew.as_secs());
        if created_at > limit { 0 } else { created_at }
    }

    /// Reserve a `created_at` for `event`, which edits the version dated
    /// `seen`. A newer version the directory holds by now is left out: dated
    /// after that one, the edit would undo what it changed.
    fn reserve_replaceable_identity_created_at_after(
        &self,
        account_ref: &str,
        event: &NostrTransportEvent,
        seen: u64,
    ) -> Result<u64, AppError> {
        let seen = self.bounded_seen_version(seen);
        match self.reserve_replaceable_identity_created_at_with_seen(
            account_ref,
            event,
            seen,
            u64::MAX,
        )? {
            Ok(created_at) | Err(created_at) => Ok(created_at),
        }
    }

    fn reserve_replaceable_identity_created_at_within(
        &self,
        account_ref: &str,
        event: &NostrTransportEvent,
        max_created_at: u64,
    ) -> Result<Result<u64, u64>, AppError> {
        let seen = self.newest_seen_version(&event.pubkey, event.kind)?;
        self.reserve_replaceable_identity_created_at_with_seen(
            account_ref,
            event,
            seen,
            max_created_at,
        )
    }

    fn reserve_replaceable_identity_created_at_with_seen(
        &self,
        account_ref: &str,
        event: &NostrTransportEvent,
        seen: u64,
        max_created_at: u64,
    ) -> Result<Result<u64, u64>, AppError> {
        let mut latest = self
            .inner
            .replaceable_identity_created_at
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let key = (event.pubkey.clone(), event.kind);
        let floor = self.read_replaceable_identity_floor_locked(&latest, account_ref, &key)?;
        let created_at = next_version_at(event.created_at, floor.max(seen));
        if created_at > max_created_at {
            return Ok(Err(created_at));
        }
        self.account_home()
            .advance_replaceable_record_floor(account_ref, key.1, created_at)?;
        latest.insert(key, created_at);
        Ok(Ok(created_at))
    }

    /// Publish one of the account's own signed replaceable records. Returns
    /// once a relay accepts it; the relays that cuts off get the same event in
    /// the background.
    pub(crate) async fn publish_replaceable_event(
        &self,
        account_id_hex: &str,
        signer: Arc<dyn transport_nostr_peeler::MarmotNostrSigner>,
        endpoints: &[TransportEndpoint],
        event: &NostrTransportEvent,
    ) -> Result<transport_nostr_adapter::NostrPublishOutcome, cgka_traits::TransportAdapterError>
    {
        let account_id = MemberId::new(hex::decode(account_id_hex).map_err(|_| {
            cgka_traits::TransportAdapterError::Other("invalid account identity".to_owned())
        })?);
        let relay_client = self.relay_client_for_account_id(account_id_hex, signer);
        let outcome = relay_client.publish_event(endpoints, event, 1).await?;
        // A caller reports a record no relay accepted as unsaved.
        if !outcome.accepted.is_empty() {
            let mut completion = QuorumCancelledDelivery::new(relay_client, account_id);
            completion.add(event, endpoints, &outcome);
            self.spawn_quorum_cancelled_delivery(completion);
        }
        Ok(outcome)
    }

    pub(crate) fn spawn_quorum_cancelled_delivery(&self, delivery: QuorumCancelledDelivery) {
        if delivery.requests.is_empty() {
            return;
        }
        let account_id_hex = hex::encode(delivery.account_id.as_slice());
        self.spawn_account_publication_copy(account_id_hex, delivery.run());
    }

    /// Track a best-effort copy of already-acknowledged public records so
    /// account removal and shutdown abort it with the indexer copies.
    fn spawn_account_publication_copy(
        &self,
        account_id_hex: String,
        copy: impl std::future::Future<Output = ()> + Send + 'static,
    ) {
        let mut tasks = self
            .inner
            .public_indexer_copy_tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if tasks.stopped
            || self.inner.storage_closed.load(Ordering::Acquire)
            || self.account_home().account(&account_id_hex).is_err()
        {
            return;
        }
        let handles = tasks.by_account.entry(account_id_hex).or_default();
        handles.retain(|handle| !handle.is_finished());
        handles.push(tokio::spawn(copy));
    }

    pub(crate) fn abort_public_indexer_copies_for_account(
        &self,
        account_id_hex: &str,
    ) -> Vec<tokio::task::JoinHandle<()>> {
        let handles = self
            .inner
            .public_indexer_copy_tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .by_account
            .remove(account_id_hex)
            .unwrap_or_default();
        for handle in &handles {
            handle.abort();
        }
        handles
    }

    pub(crate) fn abort_all_public_indexer_copies(&self) -> Vec<tokio::task::JoinHandle<()>> {
        let handles = {
            let mut tasks = self
                .inner
                .public_indexer_copy_tasks
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            tasks.stopped = true;
            tasks
                .by_account
                .drain()
                .flat_map(|(_, handles)| handles)
                .collect::<Vec<_>>()
        };
        for handle in &handles {
            handle.abort();
        }
        handles
    }

    pub fn messages(&self, label: &str) -> Result<Vec<AppMessageRecord>, AppError> {
        self.messages_with_query(label, AppMessageQuery::default())
    }

    /// Replay visible source rows in sender-timestamp order. A limit selects
    /// the newest matching window.
    pub fn messages_with_query(
        &self,
        label: &str,
        query: AppMessageQuery,
    ) -> Result<Vec<AppMessageRecord>, AppError> {
        self.read_visible_messages(label, query, None)
    }

    /// Return matching, unexpired source rows strictly after `after`, in
    /// ascending local insertion order. Start at zero and resume with the last
    /// processed row's [`AppMessageRecord::insert_order`]. The limit applies
    /// after filtering. A replay or update of a retained row keeps its position.
    pub fn messages_after_insert_order(
        &self,
        label: &str,
        query: AppMessageQuery,
        after: i64,
    ) -> Result<Vec<AppMessageRecord>, AppError> {
        self.read_visible_messages(label, query, Some(after))
    }

    /// The insert position of the newest stored row in the group, or across the account; zero
    /// when there is none. Rows [`MarmotApp::messages_after_insert_order`] returns after it were
    /// all stored later, so a consumer that reads it before subscribing to events, then pages
    /// from it, skips history and misses nothing stored meanwhile.
    pub fn latest_message_insert_order(
        &self,
        label: &str,
        group_id_hex: Option<&str>,
    ) -> Result<i64, AppError> {
        Ok(self
            .app_storage_by_label(label)?
            .latest_app_message_insert_order(group_id_hex)?)
    }

    fn read_visible_messages(
        &self,
        label: &str,
        query: AppMessageQuery,
        after: Option<i64>,
    ) -> Result<Vec<AppMessageRecord>, AppError> {
        let storage = self.app_storage_by_label(label)?;
        let query = StoredAppMessageQuery {
            group_id_hex: query.group_id_hex,
            kinds: query.kinds,
            limit: query.limit,
        };
        let rows = match after {
            Some(after) => storage.visible_app_messages_after_insert_order(query, after)?,
            None => storage.visible_app_messages(query)?,
        };
        Ok(rows
            .into_iter()
            .map(app_message_record_from_stored)
            .collect())
    }

    pub(crate) fn resolve_reinit_lineage_head_hex(
        &self,
        label: &str,
        group_id_hex: &str,
    ) -> Result<String, AppError> {
        let storage = self.account_storage(label)?;
        Ok(storage
            .app_storage()
            .resolve_reinit_lineage_head_hex(group_id_hex)?)
    }

    pub(crate) fn resolve_reinit_lineage_head_hex_rw(
        &self,
        label: &str,
        group_id_hex: &str,
    ) -> Result<String, AppError> {
        let storage = self.account_storage(label)?;
        Ok(storage
            .app_storage()
            .resolve_reinit_lineage_head_hex_rw(group_id_hex)?)
    }

    pub(crate) fn resolve_reinit_lineage_head_group_id(
        &self,
        label: &str,
        group_id: &GroupId,
    ) -> Result<GroupId, AppError> {
        self.resolve_reinit_lineage_head_group_id_with(label, group_id, false)
    }

    pub(crate) fn resolve_reinit_lineage_head_group_id_rw(
        &self,
        label: &str,
        group_id: &GroupId,
    ) -> Result<GroupId, AppError> {
        self.resolve_reinit_lineage_head_group_id_with(label, group_id, true)
    }

    fn resolve_reinit_lineage_head_group_id_with(
        &self,
        label: &str,
        group_id: &GroupId,
        rw: bool,
    ) -> Result<GroupId, AppError> {
        let storage = self.account_storage(label)?;
        let requested_hex = hex::encode(group_id.as_slice());
        let head_hex = if rw {
            storage
                .app_storage()
                .resolve_reinit_lineage_head_hex_rw(&requested_hex)?
        } else {
            storage
                .app_storage()
                .resolve_reinit_lineage_head_hex(&requested_hex)?
        };
        if head_hex == requested_hex {
            Ok(group_id.clone())
        } else {
            Ok(GroupId::new(hex::decode(&head_hex)?))
        }
    }

    /// Resolve one app-visible event by group/message id, applying block policy.
    pub fn message_by_id(
        &self,
        label: &str,
        group_id_hex: &str,
        message_id_hex: &str,
    ) -> Result<Option<AppMessageRecord>, AppError> {
        let storage = self.app_storage_by_label(label)?;
        let head_hex = storage.resolve_reinit_lineage_head_hex(group_id_hex)?;
        let record = if let Some(origin_hex) =
            storage.message_origin_group_id_hex(&head_hex, message_id_hex)?
        {
            storage.app_message(&origin_hex, message_id_hex)?
        } else {
            let mut found = None;
            for hop_hex in storage
                .reinit_lineage_chain_hex(&head_hex)?
                .into_iter()
                .rev()
            {
                if let Some(candidate) = storage.app_message(&hop_hex, message_id_hex)? {
                    found = Some(candidate);
                    break;
                }
            }
            found
        };
        let Some(record) = record else {
            return Ok(None);
        };
        if !storage.is_app_author_visible(&record.sender, &head_hex)? {
            return Ok(None);
        }
        Ok(Some(app_message_record_from_stored(record)))
    }

    /// Resolve the reacted-to target for a reaction notification from the
    /// materialized timeline (the user-visible truth) rather than raw
    /// `app_events`. Filters by id directly, so the group's full history is not
    /// scanned. Returns the small [`storage_sqlite::TimelineMessageTarget`]
    /// view carrying sender + plaintext + kind + deleted/invalidated flags;
    /// `None` when the id is absent in that group (e.g. retention-pruned, so the
    /// reaction's author cannot be verified).
    pub fn reaction_target(
        &self,
        label: &str,
        group_id_hex: &str,
        message_id_hex: &str,
    ) -> Result<Option<storage_sqlite::TimelineMessageTarget>, AppError> {
        Ok(self
            .app_storage_by_label(label)?
            .timeline_message_target(group_id_hex, message_id_hex)?)
    }

    pub fn timeline_messages_with_query(
        &self,
        label: &str,
        query: TimelineMessageQuery,
    ) -> Result<TimelinePage, AppError> {
        let _span = tracing::debug_span!(
            target: "marmot_app::timeline",
            "timeline_messages_with_query",
            method = "timeline_messages_with_query"
        )
        .entered();
        Ok(self.app_storage_by_label(label)?.message_timeline(query)?)
    }

    pub(crate) fn retention_expiry_scan(
        &self,
        label: &str,
        group_id_hex: &str,
        now_seconds: u64,
        skew_now_seconds: u64,
    ) -> Result<storage_sqlite::RetentionExpiryScan, AppError> {
        let (account, storage) = self.account_and_storage(label)?;
        Ok(storage.retention_expiry_scan(
            &account.account_id_hex,
            group_id_hex,
            now_seconds,
            skew_now_seconds,
        )?)
    }

    pub(crate) fn groups_with_expiring_app_events(
        &self,
        label: &str,
        now_seconds: u64,
    ) -> Result<Vec<String>, AppError> {
        Ok(self
            .app_storage_for(label)?
            .groups_with_expiring_app_events(now_seconds)?)
    }

    pub(crate) fn earliest_retention_expiry_after(
        &self,
        label: &str,
        after_seconds: u64,
    ) -> Result<Option<u64>, AppError> {
        Ok(self
            .app_storage_for(label)?
            .earliest_retention_expiry_after(after_seconds)?)
    }

    pub fn message_edit_history(
        &self,
        label: &str,
        group: &str,
        target: &str,
        before: Option<(u64, String)>,
        limit: usize,
    ) -> Result<TimelineEditHistoryPage, AppError> {
        Ok(self
            .app_storage_by_label(label)?
            .message_edit_history(group, target, before, limit)?)
    }

    pub fn poll_votes(
        &self,
        label: &str,
        group_id_hex: &str,
        poll_event_id: &str,
        after: Option<(u64, String)>,
        limit: usize,
    ) -> Result<PollVotePage, AppError> {
        Ok(self.app_storage_by_label(label)?.poll_votes(
            group_id_hex,
            poll_event_id,
            after,
            limit,
        )?)
    }

    pub fn timeline_message(
        &self,
        label: &str,
        group_id_hex: &str,
        message_id_hex: &str,
    ) -> Result<Option<TimelineMessageRecord>, AppError> {
        Ok(self
            .app_storage_by_label(label)?
            .timeline_message(group_id_hex, message_id_hex)?)
    }

    pub fn chat_list(
        &self,
        label: &str,
        include_archived: bool,
    ) -> Result<Vec<ChatListRow>, AppError> {
        let mut rows = self
            .chat_list_storage(label)?
            .chat_list_rows(ChatListQuery { include_archived })?;
        self.hydrate_chat_list_rows(&mut rows)?;
        Ok(rows)
    }

    pub(crate) fn folder_unread_mentions(
        &self,
        account: &AccountSummary,
    ) -> Result<Vec<String>, AppError> {
        self.read_folder(account, |store| {
            self.prepare_chat_list_projection(account, Some(store))?;
            Ok(store.app_storage().folder_unread_mentions(|tags| {
                crate::notifications::tags_mention_account(tags, &account.account_id_hex)
            })?)
        })
    }

    pub(crate) fn folder_pending_sends(
        &self,
        account: &AccountSummary,
    ) -> Result<Vec<String>, AppError> {
        self.read_folder(account, |store| {
            Ok(store.app_storage().folder_pending_sends()?)
        })
    }

    fn read_folder(
        &self,
        account: &AccountSummary,
        read: impl FnOnce(&SqliteAccountStorage) -> Result<Vec<String>, AppError>,
    ) -> Result<Vec<String>, AppError> {
        let label = &account.label;
        let check_owner = || -> Result<(), AppError> {
            if self.account_home().account(label)?.account_id_hex != account.account_id_hex {
                return Err(AccountHomeError::AccountIdMismatch.into());
            }
            Ok(())
        };
        check_owner()?;
        self.ensure_account_state(label)?;
        // Keep preparation and the query on one connection across label reuse.
        let store = self.account_storage(label)?;
        check_owner()?;
        let groups = read(&store)?;
        check_owner()?;
        if !self.account_storage_is_current(label, &store) {
            return Err(
                cgka_traits::StorageError::Closed("folder account store evicted".into()).into(),
            );
        }
        Ok(groups)
    }

    pub fn chat_list_row(
        &self,
        label: &str,
        group_id_hex: &str,
    ) -> Result<Option<ChatListRow>, AppError> {
        let app = self.chat_list_storage(label)?;
        let resolved_hex = app.resolve_reinit_lineage_head_hex(group_id_hex)?;
        let mut row = app.chat_list_row(&resolved_hex)?;
        self.hydrate_chat_list_row(row.as_mut());
        Ok(row)
    }

    /// Direct-conversation candidates for a peer-keyed reuse lookup.
    ///
    /// This is the SQL-filtered chat-list projection only: empty group name,
    /// roster size 2, and a persisted member-index hit for `peer_account_id_hex`.
    /// It does not transfer named chats, 3+ member chats, or Direct chats with
    /// a different peer, and it does not hydrate last-message display names.
    pub fn direct_conversation_candidates(
        &self,
        label: &str,
        peer_account_id_hex: &str,
    ) -> Result<Vec<ChatListRow>, AppError> {
        Ok(self
            .chat_list_storage(label)?
            .direct_conversation_candidate_rows(peer_account_id_hex)?)
    }

    /// Pin or unpin one unarchived local chat and return the complete
    /// authoritative pin order after the transaction.
    pub fn set_chat_pinned(
        &self,
        label: &str,
        group_id_hex: &str,
        pinned: bool,
    ) -> Result<ChatPinState, AppError> {
        let (state, _) = self.set_chat_pinned_resolving_head(label, group_id_hex, pinned)?;
        Ok(state)
    }

    pub(crate) fn set_chat_pinned_resolving_head(
        &self,
        label: &str,
        group_id_hex: &str,
        pinned: bool,
    ) -> Result<(ChatPinState, String), AppError> {
        let (state, resolved_hex) = self
            .app_storage_by_label(label)?
            .set_chat_pinned_at_head(group_id_hex, pinned)
            .map_err(chat_pin_error_from_storage)?;
        // The worker knows its account by label, whatever reference named it.
        // The pin is saved: a failed lookup only skips the wake.
        if let Ok(account) = self.account_home().account(label) {
            self.inner
                .device_group_wakes
                .small_state_edited(&account.label);
        }
        Ok((state, resolved_hex))
    }

    /// Atomically replace the order of the current pinned set.
    ///
    /// The input must contain every currently pinned group exactly once.
    pub fn set_pinned_chat_order(
        &self,
        label: &str,
        ordered_group_ids: &[String],
    ) -> Result<ChatPinState, AppError> {
        let app_storage = self.app_storage_by_label(label)?;
        let mut resolved_ids = Vec::with_capacity(ordered_group_ids.len());
        let mut seen = HashSet::with_capacity(ordered_group_ids.len());
        for group_id_hex in ordered_group_ids {
            let head_hex = app_storage.resolve_reinit_lineage_head_hex_rw(group_id_hex)?;
            if seen.insert(head_hex.clone()) {
                resolved_ids.push(head_hex);
            }
        }
        let state = app_storage
            .set_pinned_chat_order(&resolved_ids)
            .map_err(chat_pin_error_from_storage)?;
        // The worker knows its account by label, whatever reference named it.
        // The pin is saved: a failed lookup only skips the wake.
        if let Ok(account) = self.account_home().account(label) {
            self.inner
                .device_group_wakes
                .small_state_edited(&account.label);
        }
        Ok(state)
    }

    /// Per-account unread aggregate for the account-switcher and application
    /// badge (mdk#461, mdk#1460). Each account's count is read from its
    /// materialized `chat_list_rows` projection (a single grouped
    /// `COUNT`/`SUM`), so this does not require switching into, or loading a
    /// full session/timeline for, any account — non-active accounts are
    /// reported too. `attention_only_conversations` counts each active unarchived
    /// pending invitation once and accepted manual-only reminders, without
    /// overlapping unread-message totals. Archived and departed/departing chats
    /// contribute nothing.
    ///
    /// Only local-signing accounts are reported (matching `managed_accounts`).
    /// The chat-list projection is built from the on-disk store if missing;
    /// this is a local operation and never touches the network. Intended for
    /// account-switcher scale, this does one encrypted database open per local
    /// signing account. A single account that fails to open or project is
    /// skipped with a privacy-safe warning rather than failing the whole query.
    pub fn account_unread_summary(&self) -> Result<Vec<AccountUnread>, AppError> {
        let accounts = self
            .account_home()
            .accounts()?
            .into_iter()
            .filter(|account| account.local_signing)
            .collect::<Vec<_>>();
        let mut summaries = Vec::with_capacity(accounts.len());
        for account in accounts {
            match self.account_unread_for(&account) {
                Ok(summary) => summaries.push(summary),
                Err(error) => {
                    tracing::warn!(
                        target: "marmot_app::storage",
                        method = "account_unread_summary",
                        error_kind = error.privacy_safe_kind(),
                        "skipped an account whose unread aggregate could not be computed"
                    );
                }
            }
        }
        Ok(summaries)
    }

    fn account_unread_for(&self, account: &AccountSummary) -> Result<AccountUnread, AppError> {
        self.ensure_account_state(&account.label)?;
        self.ensure_chat_list_projection(account)?;
        let total = self
            .account_storage(&account.label)?
            .app_storage()
            .account_unread_total()?;
        Ok(AccountUnread {
            account_id_hex: account.account_id_hex.clone(),
            unread_count: total.unread_count,
            unread_conversations: total.unread_conversations,
            attention_only_conversations: total.attention_only_conversations,
            has_unread: total.has_unread(),
        })
    }

    fn refresh_chat_list_row(
        &self,
        label: &str,
        group_id_hex: &str,
    ) -> Result<Option<ChatListRow>, AppError> {
        let account = self.account_home().account(label)?;
        let classifier = Self::chat_list_mention_classifier(&account.account_id_hex);
        let mut row = self
            .account_storage(&account.label)?
            .app_storage()
            .refresh_chat_list_row(&account.account_id_hex, group_id_hex, &classifier)?;
        self.hydrate_chat_list_row(row.as_mut());
        Ok(row)
    }

    fn sync_chat_list_row(
        &self,
        label: &str,
        group_id_hex: &str,
    ) -> Result<Option<ChatListRow>, AppError> {
        let account = self.account_home().account(label)?;
        let classifier = Self::chat_list_mention_classifier(&account.account_id_hex);
        let mut row = self
            .account_storage(&account.label)?
            .app_storage()
            .sync_chat_list_row(&account.account_id_hex, group_id_hex, &classifier)?;
        self.hydrate_chat_list_row(row.as_mut());
        Ok(row)
    }

    fn refresh_chat_list_row_for_messages(
        &self,
        label: &str,
        group_id_hex: &str,
        message_ids_hex: &[String],
    ) -> Result<(Option<ChatListRow>, bool), AppError> {
        let account = self.account_home().account(label)?;
        let classifier = Self::chat_list_mention_classifier(&account.account_id_hex);
        let (mut row, content_changed) = self
            .account_storage(&account.label)?
            .app_storage()
            .refresh_chat_list_row_for_messages_with_content_change(
                &account.account_id_hex,
                group_id_hex,
                message_ids_hex,
                &classifier,
            )?;
        self.hydrate_chat_list_row(row.as_mut());
        Ok((row, content_changed))
    }

    pub fn initialize_chat_read_state(
        &self,
        label: &str,
        group_id_hex: &str,
    ) -> Result<Option<ChatListRow>, AppError> {
        let account = self.ready_account(label)?;
        let classifier = Self::chat_list_mention_classifier(&account.account_id_hex);
        let mut row = self
            .account_storage(&account.label)?
            .app_storage()
            .ensure_chat_read_state_initialized(
                &account.account_id_hex,
                group_id_hex,
                &classifier,
            )?;
        self.hydrate_chat_list_row(row.as_mut());
        Ok(row)
    }

    pub fn mark_timeline_message_read(
        &self,
        label: &str,
        group_id_hex: &str,
        message_id_hex: &str,
    ) -> Result<Option<ChatListRow>, AppError> {
        let account = self.ready_account(label)?;
        let classifier = Self::chat_list_mention_classifier(&account.account_id_hex);
        let mut row = self
            .account_storage(&account.label)?
            .app_storage()
            .mark_timeline_message_read(
                &account.account_id_hex,
                group_id_hex,
                message_id_hex,
                &classifier,
            )?;
        self.inner
            .device_group_wakes
            .small_state_edited(&account.label);
        self.hydrate_chat_list_row(row.as_mut());
        Ok(row)
    }

    /// Set or clear a manual-unread reminder without rewinding the cumulative
    /// timeline read marker.
    pub fn set_chat_manually_unread(
        &self,
        label: &str,
        group_id_hex: &str,
        manually_unread: bool,
    ) -> Result<Option<ChatListRow>, AppError> {
        let account = self.ready_account(label)?;
        let classifier = Self::chat_list_mention_classifier(&account.account_id_hex);
        let mut row = self
            .account_storage(&account.label)?
            .app_storage()
            .set_chat_manually_unread(
                &account.account_id_hex,
                group_id_hex,
                manually_unread,
                &classifier,
            )?;
        self.inner
            .device_group_wakes
            .small_state_edited(&account.label);
        self.hydrate_chat_list_row(row.as_mut());
        Ok(row)
    }

    pub fn notification_settings(
        &self,
        account_ref: &str,
    ) -> Result<NotificationSettings, AppError> {
        let (account, storage) = self.account_and_storage(account_ref)?;
        Ok(notification_settings_from_account(
            storage.notification_settings(&account.label, &account.account_id_hex)?,
        ))
    }

    fn chat_notification_target(
        &self,
        account_ref: &str,
        group_id_hex: &str,
    ) -> Result<(AccountSummary, storage_sqlite::SqliteAppStorage, String), AppError> {
        let account = self.ready_account(account_ref)?;
        let group = self
            .group(&account.label, group_id_hex)?
            .ok_or_else(|| AppError::UnknownGroup(group_id_hex.to_owned()))?;
        let storage = self.account_storage(&account.label)?.app_storage();
        Ok((account, storage, group.group_id_hex))
    }

    pub fn chat_notification_settings(
        &self,
        account_ref: &str,
        group_id_hex: &str,
    ) -> Result<ChatNotificationSettings, AppError> {
        let (account, storage, group) = self.chat_notification_target(account_ref, group_id_hex)?;
        let settings = storage.chat_notification_settings(&group)?;
        Ok(chat_notification_settings_from_account(
            account.label,
            account.account_id_hex,
            settings,
        ))
    }

    pub fn set_chat_muted(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        muted_until_ms: Option<i64>,
    ) -> Result<ChatNotificationSettings, AppError> {
        let (account, storage, group) = self.chat_notification_target(account_ref, group_id_hex)?;
        let settings = storage.set_chat_muted(&group, muted_until_ms)?;
        self.inner
            .device_group_wakes
            .small_state_edited(&account.label);
        Ok(chat_notification_settings_from_account(
            account.label,
            account.account_id_hex,
            settings,
        ))
    }

    pub fn clear_chat_muted(
        &self,
        account_ref: &str,
        group_id_hex: &str,
    ) -> Result<ChatNotificationSettings, AppError> {
        let (account, storage, group) = self.chat_notification_target(account_ref, group_id_hex)?;
        let settings = storage.clear_chat_muted(&group)?;
        self.inner
            .device_group_wakes
            .small_state_edited(&account.label);
        Ok(chat_notification_settings_from_account(
            account.label,
            account.account_id_hex,
            settings,
        ))
    }

    /// Set a chat's notification mode. `All` is stored too, so a later `ReInit`
    /// stitch cannot replace it with a predecessor's mode. The mute is left as
    /// it is. The mode is this device's own: it is not part of the
    /// small state shared with the account's other devices.
    pub fn set_chat_notification_mode(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        mode: ChatNotificationMode,
    ) -> Result<ChatNotificationSettings, AppError> {
        let (account, storage, group) = self.chat_notification_target(account_ref, group_id_hex)?;
        let settings =
            storage.set_chat_notification_mode(&group, chat_notification_mode_to_account(mode))?;
        Ok(chat_notification_settings_from_account(
            account.label,
            account.account_id_hex,
            settings,
        ))
    }

    pub fn set_local_notifications_enabled(
        &self,
        account_ref: &str,
        enabled: bool,
    ) -> Result<NotificationSettings, AppError> {
        let (account, storage) = self.account_and_storage(account_ref)?;
        Ok(notification_settings_from_account(
            storage.set_local_notifications_enabled(
                &account.label,
                &account.account_id_hex,
                enabled,
            )?,
        ))
    }

    pub fn set_native_push_enabled(
        &self,
        account_ref: &str,
        enabled: bool,
    ) -> Result<NotificationSettings, AppError> {
        let (account, storage) = self.account_and_storage(account_ref)?;
        Ok(notification_settings_from_account(
            storage.set_native_push_enabled(&account.label, &account.account_id_hex, enabled)?,
        ))
    }

    pub fn push_registration(
        &self,
        account_ref: &str,
    ) -> Result<Option<PushRegistration>, AppError> {
        Ok(self
            .stored_push_registration(account_ref)?
            .map(|stored| stored.registration))
    }

    pub(crate) fn stored_push_registration(
        &self,
        account_ref: &str,
    ) -> Result<Option<notifications::StoredPushRegistration>, AppError> {
        let (account, storage) = self.account_and_storage(account_ref)?;
        storage
            .push_registration(&account.label)?
            .map(stored_push_registration_from_account)
            .transpose()
    }

    fn prepare_push_registration(
        &self,
        account_ref: &str,
        platform: PushPlatform,
        raw_token: &str,
        server_pubkey_hex: &str,
        relay_hint: Option<String>,
    ) -> Result<(String, PushRegistration, Vec<u8>), AppError> {
        let account = self.ready_account(account_ref)?;
        let token_bytes = parse_provider_token(platform, raw_token)?;
        let server_pubkey = PublicKey::parse(server_pubkey_hex)
            .map_err(|_| AppError::InvalidPushServer("server pubkey must be valid".into()))?;
        let now = self.wall_now_ms();
        let registration = PushRegistration {
            account_ref: account.label.clone(),
            account_id_hex: account.account_id_hex.clone(),
            platform,
            token_fingerprint: local_push_token_fingerprint(
                &account.account_id_hex,
                platform,
                &token_bytes,
            )?,
            server_pubkey_hex: server_pubkey.to_hex(),
            relay_hint: relay_hint.and_then(|relay| {
                let relay = relay.trim().to_owned();
                (!relay.is_empty()).then_some(relay)
            }),
            created_at_ms: now,
            updated_at_ms: now,
            last_shared_at_ms: None,
        };
        Ok((account.label, registration, token_bytes))
    }

    pub fn upsert_push_registration(
        &self,
        account_ref: &str,
        platform: PushPlatform,
        raw_token: &str,
        server_pubkey_hex: &str,
        relay_hint: Option<String>,
    ) -> Result<PushRegistration, AppError> {
        let (label, registration, token_bytes) = self.prepare_push_registration(
            account_ref,
            platform,
            raw_token,
            server_pubkey_hex,
            relay_hint,
        )?;
        let stored = self
            .account_storage(&label)?
            .app_storage()
            .upsert_push_registration(
                account_push_registration_from_app(registration),
                token_bytes,
            )?;
        Ok(stored_push_registration_from_account(stored)?.registration)
    }

    pub fn upsert_push_registration_v2(
        &self,
        account_ref: &str,
        platform: PushPlatform,
        raw_token: &str,
        server_pubkey_hex: &str,
        server_kem_pk: Option<&[u8]>,
        relay_hint: Option<String>,
    ) -> Result<PushRegistration, AppError> {
        let (label, registration, token_bytes) = self.prepare_push_registration(
            account_ref,
            platform,
            raw_token,
            server_pubkey_hex,
            relay_hint,
        )?;
        let kem_config = match server_kem_pk {
            Some(pk) => {
                let (normalized_server, key_id) =
                    notifications::push_v2::validate_server_kem_public_key(
                        &registration.server_pubkey_hex,
                        pk,
                    )?;
                Some(storage_sqlite::AccountPushServerKemConfig {
                    server_pubkey_hex: normalized_server,
                    server_kem_pk: pk.to_vec(),
                    server_key_id_hex: hex::encode(key_id),
                    updated_at_ms: registration.updated_at_ms,
                })
            }
            None => None,
        };
        let stored = self
            .account_storage(&label)?
            .app_storage()
            .upsert_push_registration_with_kem(
                account_push_registration_from_app(registration),
                token_bytes,
                kem_config.as_ref(),
            )?;
        Ok(stored_push_registration_from_account(stored)?.registration)
    }

    /// The `marmot-push-v2` key this account encrypts its token to for
    /// `server_pubkey_hex`: the one the host pinned, else the deployment's
    /// ([`MarmotDeployment::push_server_kems`]).
    pub fn push_server_kem_config(
        &self,
        account_ref: &str,
        server_pubkey_hex: &str,
    ) -> Result<Option<PushServerKemConfig>, AppError> {
        let account = self.ready_account(account_ref)?;
        let normalized = PublicKey::parse(server_pubkey_hex)
            .map_err(|_| AppError::InvalidPushServer("server pubkey must be valid".into()))?
            .to_hex();
        let pinned = self
            .account_storage(&account.label)?
            .app_storage()
            .push_server_kem_config(&normalized)?;
        Ok(match pinned {
            Some(pinned) => Some(push_server_kem_config_from_account(pinned)),
            None => self.inner.config.deployment.push_server_kem(&normalized),
        })
    }

    pub fn set_push_server_kem_public_key(
        &self,
        account_ref: &str,
        server_pubkey_hex: &str,
        server_kem_pk: &[u8],
    ) -> Result<PushServerKemConfig, AppError> {
        let account = self.ready_account(account_ref)?;
        let (normalized_server, key_id) = notifications::push_v2::validate_server_kem_public_key(
            server_pubkey_hex,
            server_kem_pk,
        )?;
        let config = PushServerKemConfig {
            server_pubkey_hex: normalized_server,
            server_kem_pk: server_kem_pk.to_vec(),
            server_key_id_hex: hex::encode(key_id),
            updated_at_ms: self.wall_now_ms(),
        };
        let (stored, _changed) = self
            .account_storage(&account.label)?
            .app_storage()
            .upsert_push_server_kem_config(&account_push_server_kem_config_from_app(&config))?;
        Ok(push_server_kem_config_from_account(stored))
    }

    pub fn clear_push_registration(&self, account_ref: &str) -> Result<(), AppError> {
        let (account, storage) = self.account_and_storage(account_ref)?;
        storage.clear_push_registration(&account.label)?;
        Ok(())
    }

    pub(crate) fn mark_push_registration_shared(
        &self,
        account_ref: &str,
        token_fingerprint: &str,
        registration_updated_at_ms: i64,
        shared_at_ms: i64,
    ) -> Result<bool, AppError> {
        let (account, storage) = self.account_and_storage(account_ref)?;
        Ok(storage.mark_push_registration_shared(
            &account.label,
            token_fingerprint,
            registration_updated_at_ms,
            shared_at_ms,
        )?)
    }

    pub(crate) fn pending_push_registration_shares(
        &self,
        account_ref: &str,
        token_fingerprint: &str,
        registration_updated_at_ms: i64,
    ) -> Result<Vec<String>, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .pending_push_registration_shares(token_fingerprint, registration_updated_at_ms)?)
    }

    pub(crate) fn mark_push_registration_share_attempted(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        token_fingerprint: &str,
        registration_updated_at_ms: i64,
        attempted_at_ms: i64,
    ) -> Result<(), AppError> {
        self.app_storage_for(account_ref)?
            .mark_push_registration_share_attempted(
                group_id_hex,
                token_fingerprint,
                registration_updated_at_ms,
                attempted_at_ms,
            )?;
        Ok(())
    }

    pub(crate) fn complete_push_registration_share(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        token_fingerprint: &str,
        registration_updated_at_ms: i64,
    ) -> Result<bool, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .complete_push_registration_share(
                group_id_hex,
                token_fingerprint,
                registration_updated_at_ms,
            )?)
    }

    pub(crate) fn queue_push_registration_removals(
        &self,
        account_ref: &str,
        registration: PushRegistration,
    ) -> Result<usize, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .queue_push_registration_removals(
                &account_push_registration_from_app(registration),
                self.wall_now_ms(),
            )?)
    }

    pub(crate) fn queue_push_registration_removal_for_group(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        registration: &PushRegistration,
    ) -> Result<(), AppError> {
        self.app_storage_for(account_ref)?
            .queue_push_registration_removal_for_group(
                group_id_hex,
                &account_push_registration_from_app(registration.clone()),
                self.wall_now_ms(),
            )?;
        Ok(())
    }

    pub(crate) fn queue_pre_departure_push_registration_removal(
        &self,
        account_ref: &str,
        group_id_hex: &str,
    ) -> Result<Option<(String, i64)>, AppError> {
        let (account, storage) = self.account_and_storage(account_ref)?;
        Ok(storage
            .queue_pre_departure_push_registration_removal(
                &account.label,
                group_id_hex,
                self.wall_now_ms(),
            )?
            .and_then(|(registration, compensation_queued)| {
                compensation_queued
                    .then_some((registration.token_fingerprint, registration.updated_at_ms))
            }))
    }

    /// Queue the current registration for one joined group again; see
    /// `queue_current_push_registration_share_for_group` in storage.
    pub(crate) fn queue_current_push_registration_share_for_group(
        &self,
        account_ref: &str,
        group_id_hex: &str,
    ) -> Result<bool, AppError> {
        let (account, storage) = self.account_and_storage(account_ref)?;
        Ok(storage.queue_current_push_registration_share_for_group(
            &account.label,
            group_id_hex,
            self.wall_now_ms(),
        )?)
    }

    pub(crate) fn has_pending_push_registration_work(
        &self,
        account_ref: &str,
    ) -> Result<bool, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .has_pending_push_registration_work()?)
    }

    pub(crate) fn pending_push_registration_removals(
        &self,
        account_ref: &str,
    ) -> Result<Vec<(String, PushRegistration)>, AppError> {
        self.app_storage_for(account_ref)?
            .pending_push_registration_removals()?
            .into_iter()
            .map(pending_push_registration_removal_from_account)
            .collect()
    }

    pub(crate) fn mark_push_registration_removal_attempted(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        registration: &PushRegistration,
        attempted_at_ms: i64,
    ) -> Result<(), AppError> {
        let account = self.ready_account(account_ref)?;
        let pending = storage_sqlite::AccountPendingPushRegistrationRemoval {
            group_id_hex: group_id_hex.to_owned(),
            registration: account_push_registration_from_app(registration.clone()),
            last_attempted_at_ms: None,
        };
        self.account_storage(&account.label)?
            .app_storage()
            .mark_push_registration_removal_attempted(&pending, attempted_at_ms)?;
        Ok(())
    }

    pub(crate) fn complete_push_registration_removal(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        registration: &PushRegistration,
    ) -> Result<bool, AppError> {
        let account = self.ready_account(account_ref)?;
        let pending = storage_sqlite::AccountPendingPushRegistrationRemoval {
            group_id_hex: group_id_hex.to_owned(),
            registration: account_push_registration_from_app(registration.clone()),
            last_attempted_at_ms: None,
        };
        Ok(self
            .account_storage(&account.label)?
            .app_storage()
            .complete_push_registration_removal(&pending)?)
    }

    #[cfg(test)]
    pub(crate) fn upsert_group_push_token(
        &self,
        account_ref: &str,
        token: &GroupPushTokenRecord,
    ) -> Result<(), AppError> {
        self.app_storage_for(account_ref)?
            .upsert_group_push_token(&account_group_push_token_from_app(token))?;
        Ok(())
    }

    pub(crate) fn apply_local_push_token(
        &self,
        account_ref: &str,
        token: &GroupPushTokenRecord,
    ) -> Result<(), AppError> {
        self.app_storage_for(account_ref)?
            .apply_group_push_token(&account_group_push_token_from_app(token))?;
        Ok(())
    }

    pub(crate) fn group_push_tokens(
        &self,
        account_ref: &str,
        group_id_hex: &str,
    ) -> Result<Vec<GroupPushTokenRecord>, AppError> {
        Ok(self
            .stored_group_push_tokens(account_ref, group_id_hex)?
            .into_iter()
            .map(|stored| stored.record)
            .collect())
    }

    /// Every token record stored for `group_id_hex`, each with its checked
    /// stored digest.
    pub(crate) fn stored_group_push_tokens(
        &self,
        account_ref: &str,
        group_id_hex: &str,
    ) -> Result<Vec<notifications::StoredGroupPushToken>, AppError> {
        self.app_storage_for(account_ref)?
            .group_push_tokens(group_id_hex)?
            .into_iter()
            .map(group_push_token_from_account)
            .collect()
    }

    /// Every tombstone stored for `group_id_hex`. Only those that kept their
    /// owner-signed removal may be relayed.
    pub(crate) fn group_push_token_tombstones(
        &self,
        account_ref: &str,
        group_id_hex: &str,
    ) -> Result<Vec<notifications::StoredPushTokenTombstone>, AppError> {
        self.app_storage_for(account_ref)?
            .group_push_token_tombstones(group_id_hex)?
            .into_iter()
            .map(conversions::push_token_tombstone_from_account)
            .collect()
    }

    /// The epoch after which this device owes `group_id_hex` a push snapshot,
    /// if it owes one.
    pub(crate) fn group_push_snapshot_owed(
        &self,
        account_ref: &str,
        group_id_hex: &str,
    ) -> Result<Option<u64>, AppError> {
        Ok(self
            .group_push_gossip_state(account_ref, group_id_hex)?
            .and_then(|state| state.snapshot_owed_after_epoch))
    }

    /// Every group this device owes a push snapshot, with the epoch its merged
    /// epoch must pass first.
    pub(crate) fn owed_group_push_snapshots(
        &self,
        account_ref: &str,
    ) -> Result<Vec<(String, u64)>, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .owed_group_push_snapshots()?
            .into_iter()
            .filter_map(|state| {
                state
                    .snapshot_owed_after_epoch
                    .map(|after_epoch| (state.group_id_hex, after_epoch))
            })
            .collect())
    }

    /// Record that this device owes `group_id_hex` a push snapshot once its
    /// merged epoch passes `after_epoch`. The later of two owed epochs wins.
    /// Returns false unless this device is a member of the projected group.
    pub(crate) fn record_group_push_snapshot_owed(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        after_epoch: u64,
    ) -> Result<bool, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .record_group_push_snapshot_owed(group_id_hex, after_epoch)?)
    }

    /// This device's push gossip state in `group_id_hex`, if it has any.
    pub(crate) fn group_push_gossip_state(
        &self,
        account_ref: &str,
        group_id_hex: &str,
    ) -> Result<Option<storage_sqlite::AccountGroupPushGossipState>, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .group_push_gossip_state(group_id_hex)?)
    }

    /// Every group where this device owes an announce besides the one that
    /// ends its join window.
    pub(crate) fn owed_group_push_announce_states(
        &self,
        account_ref: &str,
    ) -> Result<Vec<storage_sqlite::AccountGroupPushGossipState>, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .owed_group_push_announce_states()?)
    }

    /// Record that this device owes `group_id_hex` an announce as of
    /// `owed_at_ms`. Returns the value stored, or `None` unless this device
    /// is a member of the projected group.
    pub(crate) fn record_group_push_announce_owed(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        owed_at_ms: i64,
    ) -> Result<Option<i64>, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .record_group_push_announce_owed(group_id_hex, owed_at_ms)?)
    }

    /// Every group where this device has a push join window open, or one that
    /// ended without its announce yet.
    pub(crate) fn joining_group_push_gossip_states(
        &self,
        account_ref: &str,
    ) -> Result<Vec<storage_sqlite::AccountGroupPushGossipState>, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .joining_group_push_gossip_states()?)
    }

    /// Record when this device's join to `group_id_hex` completed. Returns
    /// false unless this device is a member of the projected group.
    pub(crate) fn record_group_push_gossip_join(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        joined_at_ms: i64,
    ) -> Result<bool, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .record_group_push_gossip_join(group_id_hex, joined_at_ms)?)
    }

    /// Count `counted_ms`, time during which this device could fetch, toward
    /// every push join window whose join has completed.
    pub(crate) fn count_push_join_window_time(
        &self,
        account_ref: &str,
        counted_ms: i64,
    ) -> Result<usize, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .count_push_join_window_time(counted_ms)?)
    }

    /// Count per-group fetch time toward each specified group whose join window
    /// is open and join-completed.
    pub(crate) fn count_push_join_window_time_for_groups(
        &self,
        account_ref: &str,
        updates: &[(&str, i64)],
    ) -> Result<usize, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .count_push_join_window_time_for_groups(updates)?)
    }

    /// Groups with an unresponded-announce retry scheduled at or before
    /// `now_ms`.
    pub(crate) fn due_group_push_announce_retry_states(
        &self,
        account_ref: &str,
        now_ms: i64,
    ) -> Result<Vec<storage_sqlite::AccountGroupPushGossipState>, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .due_group_push_announce_retry_states(now_ms)?)
    }

    /// Persist the randomized join-window jitter draw for the current join
    /// window so restarts preserve the same effective window end.
    pub(crate) fn record_group_push_join_window_jitter_draw(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        joining_since_ms: i64,
        draw: u64,
    ) -> Result<bool, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .record_group_push_join_window_jitter_draw(group_id_hex, joining_since_ms, draw)?)
    }

    /// Record that this device published, at `announced_at_ms`, an announce
    /// in `group_id_hex` built while the owed announce stood at
    /// `settles_owed`, settling it if it still does. Returns false unless
    /// this device is a member of the projected group.
    #[cfg(test)]
    pub(crate) fn record_group_push_gossip_announce(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        announced_at_ms: i64,
        settles_owed: Option<i64>,
    ) -> Result<bool, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .record_group_push_gossip_announce(group_id_hex, announced_at_ms, settles_owed)?)
    }

    /// Record a published push announce and atomically update its bounded
    /// unresponded-announce retry plan.
    pub(crate) fn record_group_push_gossip_announce_with_retry(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        announced_at_ms: i64,
        settles_owed: Option<i64>,
        retry_plan: storage_sqlite::PushAnnounceRetryPlan,
    ) -> Result<bool, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .record_group_push_gossip_announce_with_retry(
                group_id_hex,
                announced_at_ms,
                settles_owed,
                retry_plan,
            )?)
    }

    /// Cancel any scheduled unresponded-announce retry for `group_id_hex`.
    pub(crate) fn clear_group_push_announce_retry(
        &self,
        account_ref: &str,
        group_id_hex: &str,
    ) -> Result<bool, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .clear_group_push_announce_retry(group_id_hex)?)
    }

    /// Persist a pending push repair ask for a ranked responder.
    pub(crate) fn upsert_push_repair_ask(
        &self,
        account_ref: &str,
        ask: &storage_sqlite::StoredPushRepairAsk,
    ) -> Result<bool, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .upsert_push_repair_ask(ask)?)
    }

    /// Persist updated cover entries for a pending push repair ask.
    pub(crate) fn update_push_repair_ask_cover(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        announcer_leaf: u32,
        version: u8,
        covered_json: &str,
    ) -> Result<bool, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .update_push_repair_ask_cover(group_id_hex, announcer_leaf, version, covered_json)?)
    }

    /// Persist the reply decision (`due_at_ms` + `lacking_json`) for a pending
    /// push repair ask.
    pub(crate) fn update_push_repair_ask_decision(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        announcer_leaf: u32,
        version: u8,
        due_at_ms: i64,
        lacking_json: &str,
    ) -> Result<bool, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .update_push_repair_ask_decision(
                group_id_hex,
                announcer_leaf,
                version,
                due_at_ms,
                lacking_json,
            )?)
    }

    /// Delete a pending push repair ask.
    pub(crate) fn delete_push_repair_ask(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        announcer_leaf: u32,
        version: u8,
    ) -> Result<bool, AppError> {
        Ok(self.app_storage_for(account_ref)?.delete_push_repair_ask(
            group_id_hex,
            announcer_leaf,
            version,
        )?)
    }

    /// Atomically enforce membership + 24 h rate limit and persist the pre-send
    /// claim for one repair reply step.
    #[expect(
        clippy::too_many_arguments,
        reason = "forwards the atomic pre-send claim parameters to SQLite storage"
    )]
    pub(crate) fn claim_push_repair_send_step(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        announcer_leaf: u32,
        version: u8,
        claim_at_ms: i64,
        rate_limit_cutoff_ms: i64,
        existing_claim_at_ms: Option<i64>,
        remaining_ask: Option<&storage_sqlite::StoredPushRepairAsk>,
    ) -> Result<storage_sqlite::PushRepairClaimOutcome, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .claim_push_repair_send_step(
                group_id_hex,
                announcer_leaf,
                version,
                claim_at_ms,
                rate_limit_cutoff_ms,
                existing_claim_at_ms,
                remaining_ask,
            )?)
    }

    /// Compensate a pre-send [`Self::claim_push_repair_send_step`] claim when
    /// the claimed intent is confirmed not to have been published or accepted.
    pub(crate) fn restore_push_repair_after_send_failure(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        announcer_leaf: u32,
        version: u8,
        restore_ask: Option<&storage_sqlite::StoredPushRepairAsk>,
        restore_reply: Option<Option<i64>>,
    ) -> Result<(), AppError> {
        self.app_storage_for(account_ref)?
            .restore_push_repair_after_send_failure(
                group_id_hex,
                announcer_leaf,
                version,
                restore_ask,
                restore_reply,
            )?;
        Ok(())
    }

    /// Delete persisted repair asks and rate-limit records for departed leaves.
    pub(crate) fn delete_push_repair_state_for_leaves(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        leaves: &[u32],
    ) -> Result<(), AppError> {
        self.app_storage_for(account_ref)?
            .delete_push_repair_state_for_leaves(group_id_hex, leaves)?;
        Ok(())
    }

    /// Prune expired push repair rate-limit entries older than `cutoff_ms`.
    pub(crate) fn prune_push_repair_replies_before(
        &self,
        account_ref: &str,
        cutoff_ms: i64,
    ) -> Result<usize, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .prune_push_repair_replies_before(cutoff_ms)?)
    }

    #[cfg(all(test, feature = "test-policy-overrides"))]
    pub(crate) fn clear_all_push_repair_state(&self, account_ref: &str) -> Result<(), AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .clear_all_push_repair_state()?)
    }

    #[cfg(all(test, feature = "test-policy-overrides"))]
    pub(crate) fn age_push_repair_replies_by(
        &self,
        account_ref: &str,
        delta_ms: i64,
    ) -> Result<(), AppError> {
        self.app_storage_for(account_ref)?
            .age_push_repair_replies_by(delta_ms)?;
        Ok(())
    }

    /// Replace the owed snapshot epoch of `group_id_hex` with `replacement`
    /// (`None` settles it) while it is still `expected`.
    pub(crate) fn replace_group_push_snapshot_owed(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        expected: u64,
        replacement: Option<u64>,
    ) -> Result<bool, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .replace_group_push_snapshot_owed(group_id_hex, expected, replacement)?)
    }

    /// Ingest inbound push-token gossip (kinds 447/448/449) into
    /// `group_push_tokens`. `active_leaves` is the carrying group's current
    /// authenticated account/device roster. Owners are verified by
    /// [`notifications::verify_push_gossip_for_profile`]; token upserts must also
    /// name a live device leaf before the spec's
    /// `(owner_ts, record_digest)` ordering primitive and tombstones (enforced by
    /// the storage `apply_*` calls) decide what mutates state. Because authority
    /// comes from each record's `owner_sig`, a kind 448 may carry — and apply —
    /// records owned by members other than `message.sender`. Returns the
    /// entries that passed owner authentication and name a current member.
    pub(crate) fn ingest_push_gossip_message(
        &self,
        account_ref: &str,
        message: &ReceivedMessage,
        active_leaves: &[cgka_traits::engine::GroupMemberLeaf],
        profile: cgka_traits::group::ProtocolProfile,
    ) -> Result<notifications::PushGossipAction, AppError> {
        let account = self.ready_account(account_ref)?;
        let group_id_hex = hex::encode(message.group_id.as_slice());
        let storage = self.account_storage(&account.label)?.app_storage();
        let action =
            notifications::parse_push_gossip(message.kind, &group_id_hex, &message.plaintext)?;
        let active_leaves = active_leaves
            .iter()
            .map(|leaf| (hex::encode(leaf.member.as_slice()), leaf.leaf_index))
            .collect::<std::collections::HashSet<_>>();
        let active_member_ids = active_leaves
            .iter()
            .map(|(member, _)| member.clone())
            .collect::<Vec<_>>();
        let action = notifications::verify_push_gossip_for_profile(
            action,
            &group_id_hex,
            &active_member_ids,
            profile,
        );
        match &action {
            notifications::PushGossipAction::Upsert(records) => {
                for record in records {
                    // A valid account signature does not make a departed
                    // sibling leaf eligible for a notification destination.
                    if active_leaves.contains(&(record.member_id_hex.clone(), record.leaf_index)) {
                        storage
                            .apply_group_push_token(&account_group_push_token_from_app(record))?;
                    }
                }
            }
            notifications::PushGossipAction::Remove(removals) => {
                for removal in removals {
                    storage.apply_group_push_token_tombstone(
                        &conversions::account_push_token_tombstone_from_removal(
                            &group_id_hex,
                            removal,
                            self.wall_now_ms(),
                        )?,
                    )?;
                }
            }
        }
        Ok(action)
    }

    /// Apply immutable engine leaf-departure facts through the account-scoped storage boundary.
    pub(crate) fn remove_group_push_tokens_for_leaves(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        leaves: &[cgka_traits::engine::GroupMemberLeaf],
        departed_members: &[MemberId],
    ) -> Result<(), AppError> {
        let account = self.ready_account(account_ref)?;
        let leaves = leaves
            .iter()
            .map(|leaf| (hex::encode(leaf.member.as_slice()), leaf.leaf_index))
            .collect::<Vec<_>>();
        let departed_members = departed_members
            .iter()
            .map(|member| hex::encode(member.as_slice()))
            .collect::<Vec<_>>();
        self.account_storage(&account.label)?
            .app_storage()
            .remove_group_push_tokens_for_leaves(group_id_hex, &leaves, &departed_members)?;
        Ok(())
    }

    /// Apply our own owner-signed removal locally: tombstone the record key with
    /// the removal's `(owner_ts, record_digest)` stamp so a later stale kind 448
    /// relaying our pre-removal record cannot resurrect it.
    pub(crate) fn apply_local_push_removal(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        removal: &notifications::PushTokenRemovalRecord,
    ) -> Result<(), AppError> {
        let account = self.ready_account(account_ref)?;
        let tombstone = conversions::account_push_token_tombstone_from_removal(
            group_id_hex,
            removal,
            self.wall_now_ms(),
        )?;
        self.account_storage(&account.label)?
            .app_storage()
            .apply_group_push_token_tombstone(&tombstone)?;
        Ok(())
    }

    pub(crate) fn active_group_push_tokens_v2(
        &self,
        account_ref: &str,
        group_id_hex: &str,
    ) -> Result<Vec<notifications::StoredGroupPushTokenV2>, AppError> {
        self.app_storage_for(account_ref)?
            .active_group_push_tokens_v2(group_id_hex)?
            .into_iter()
            .map(stored_group_push_token_v2_from_account)
            .collect()
    }

    pub(crate) fn active_group_push_token_tombstones_v2(
        &self,
        account_ref: &str,
        group_id_hex: &str,
    ) -> Result<Vec<notifications::StoredPushTokenTombstoneV2>, AppError> {
        self.app_storage_for(account_ref)?
            .active_group_push_token_tombstones_v2(group_id_hex)?
            .into_iter()
            .map(stored_push_token_tombstone_v2_from_account)
            .collect()
    }

    pub(crate) fn apply_group_push_token_v2(
        &self,
        account_ref: &str,
        token: &notifications::StoredGroupPushTokenV2,
    ) -> Result<bool, AppError> {
        let account = self.ready_account(account_ref)?;
        let row = account_group_push_token_v2_from_app(token, self.wall_now_ms());
        Ok(self
            .account_storage(&account.label)?
            .app_storage()
            .apply_group_push_token_v2(&row)?)
    }

    pub(crate) fn apply_group_push_token_v2_tombstone(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        tombstone: &notifications::StoredPushTokenTombstoneV2,
    ) -> Result<bool, AppError> {
        let account = self.ready_account(account_ref)?;
        let row =
            account_push_token_tombstone_v2_from_app(group_id_hex, tombstone, self.wall_now_ms());
        Ok(self
            .account_storage(&account.label)?
            .app_storage()
            .apply_group_push_token_v2_tombstone(&row)?)
    }

    pub(crate) fn max_own_push_v2_owner_ts(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        binding: &storage_sqlite::AccountPushLeafBindingV2,
        platform: PushPlatform,
        server_pubkey_hex: &str,
    ) -> Result<Option<u64>, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .max_own_push_v2_owner_ts(
                group_id_hex,
                binding,
                platform.platform_byte(),
                server_pubkey_hex,
            )?)
    }

    pub(crate) fn reconcile_group_push_v2_leaves(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        active_bindings: &[storage_sqlite::AccountPushLeafBindingV2],
        current_epoch: u64,
        max_rewind_commits: u64,
    ) -> Result<storage_sqlite::PushV2ReconcileOutcome, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .reconcile_group_push_v2_leaves(
                group_id_hex,
                active_bindings,
                current_epoch,
                max_rewind_commits,
            )?)
    }

    pub(crate) fn set_group_self_membership(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        membership: SelfMembership,
    ) -> Result<(), AppError> {
        let (account, storage) = self.account_and_storage(account_ref)?;
        // A voluntary departure stays voluntary. `Left` is written the moment
        // this device publishes its leave; the commit that later realizes it
        // is authored by a peer, and the roster-derived classification of
        // that commit reads as an eviction. Now that peers apply a leave
        // within seconds (mdk#1736) the two writes land back to back, so the
        // eviction must never overwrite the recorded intent. Nor may a sibling
        // removing this device's leaf (mdk#2628 D62).
        if matches!(
            membership,
            SelfMembership::Removed | SelfMembership::DeviceRemoved
        ) && storage.group_self_membership(group_id_hex)? == Some(SelfMembership::Left)
        {
            tracing::debug!(
                target: "marmot_app",
                method = "set_group_self_membership",
                "keeping voluntary Left classification over a realized removal"
            );
            return Ok(());
        }
        storage.set_group_self_membership(group_id_hex, membership)?;
        // The chat-list row keeps its own copy of the membership. Nothing
        // else rewrites it, and an idle account may skip the checkpoint save
        // that used to mark the list stale (mdk#2923).
        self.invalidate_chat_list_projection(&account.label);
        Ok(())
    }

    /// Storage-owned `account_groups.self_membership` for roster and chat-list
    /// reads. In-memory `AppClient.state.groups` may lag after a local leave or
    /// observed self-eviction because those paths write storage directly.
    pub(crate) fn stored_group_self_membership(
        &self,
        label: &str,
        group_id_hex: &str,
    ) -> Result<Option<SelfMembership>, AppError> {
        Ok(self
            .app_storage_by_label(label)?
            .group_self_membership(group_id_hex)?)
    }

    /// The saved `account_groups` row's standing a co-member read judges the
    /// group by, or `None` when the group has no saved row (mdk#3273 PR 4).
    pub(crate) fn stored_group_standing(
        &self,
        label: &str,
        group_id_hex: &str,
    ) -> Result<Option<storage_sqlite::StoredGroupStanding>, AppError> {
        Ok(self
            .app_storage_by_label(label)?
            .group_standing(group_id_hex)?)
    }

    pub(crate) fn arm_epoch_backfill_intents(
        &self,
        label: &str,
        intents: &[storage_sqlite::StoredEpochBackfillIntent],
    ) -> Result<(), AppError> {
        self.app_storage_by_label(label)?
            .arm_epoch_backfill_intents(intents)?;
        Ok(())
    }

    /// `group_id_hex` of every `account_groups` row carrying
    /// `self_membership = 'member'`. The one-time open/upgrade backfill reads
    /// this complete candidate set only while its account marker is absent.
    pub(crate) fn account_group_ids_defaulting_to_member(
        &self,
        account_ref: &str,
    ) -> Result<Vec<String>, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .account_group_ids_defaulting_to_member()?)
    }

    /// Whether the named once-only account-import marker has been recorded.
    pub(crate) fn account_import_marker(
        &self,
        account_ref: &str,
        name: &str,
    ) -> Result<bool, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .account_import_marker(name)?)
    }

    /// Record the named once-only account-import marker as complete.
    pub(crate) fn mark_account_import_complete(
        &self,
        account_ref: &str,
        name: &str,
    ) -> Result<(), AppError> {
        self.app_storage_for(account_ref)?
            .mark_account_import_complete(name)?;
        Ok(())
    }

    /// Test seam: empty the peer index and clear its completion marker so the
    /// next account-worker open looks like the first open after migration 50.
    #[cfg(any(test, feature = "test-policy-overrides"))]
    pub fn reset_direct_conversation_members_backfill_for_test(
        &self,
        account_ref: &str,
    ) -> Result<(), AppError> {
        self.app_storage_for(account_ref)?
            .reset_direct_conversation_members_backfill(
                DIRECT_CONVERSATION_MEMBERS_BACKFILL_MARKER,
            )?;
        Ok(())
    }

    /// Reconcile hydrated canonical device leaves through account-scoped storage.
    pub(crate) fn reconcile_group_push_token_leaves(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        leaves: &[cgka_traits::engine::GroupMemberLeaf],
    ) -> Result<usize, AppError> {
        let account = self.ready_account(account_ref)?;
        let leaves = leaves
            .iter()
            .map(|leaf| (hex::encode(leaf.member.as_slice()), leaf.leaf_index))
            .collect::<Vec<_>>();
        Ok(self
            .account_storage(&account.label)?
            .app_storage()
            .reconcile_group_push_token_leaves(group_id_hex, &leaves)?)
    }

    pub(crate) fn remove_stale_group_push_tokens(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        active_members: &[String],
    ) -> Result<usize, AppError> {
        Ok(self
            .app_storage_for(account_ref)?
            .remove_stale_group_push_tokens(group_id_hex, active_members)?)
    }

    /// `member_leaves` is the group's canonical device roster and
    /// `local_leaf_index` this device's own leaf, both read from the live
    /// session (mdk#2622).
    pub(crate) fn group_push_debug_info(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        member_leaves: &[cgka_traits::engine::GroupMemberLeaf],
        local_leaf_index: Option<u32>,
    ) -> Result<GroupPushDebugInfo, AppError> {
        let (account, storage) = self.account_and_storage(account_ref)?;
        let settings = notification_settings_from_account(
            storage.notification_settings(&account.label, &account.account_id_hex)?,
        );
        let registration = storage
            .push_registration(&account.label)?
            .map(stored_push_registration_from_account)
            .transpose()?;
        let v1_tokens = storage
            .group_push_tokens(group_id_hex)?
            .into_iter()
            .map(|token| group_push_token_from_account(token).map(|stored| stored.record))
            .collect::<Result<Vec<_>, _>>()?;
        let v2_tokens = storage
            .active_group_push_tokens_v2(group_id_hex)?
            .into_iter()
            .map(stored_group_push_token_v2_from_account)
            .collect::<Result<Vec<_>, _>>()?;
        let mut tokens = Vec::with_capacity(v2_tokens.len() + v1_tokens.len());
        let mut covered = std::collections::HashSet::with_capacity(v2_tokens.len());
        for stored in v2_tokens {
            let record = stored.record;
            covered.insert((
                record.member_id_hex.clone(),
                record.leaf_index,
                record.platform,
                record.server_pubkey_hex.clone(),
            ));
            tokens.push(GroupPushTokenRecord {
                group_id_hex: record.group_id_hex,
                member_id_hex: record.member_id_hex,
                leaf_index: record.leaf_index,
                platform: record.platform,
                token_fingerprint: record.token_fingerprint,
                server_pubkey_hex: record.server_pubkey_hex,
                relay_hint: record.relay_hint,
                encrypted_token: Vec::new(),
                owner_ts: i64::try_from(record.owner_ts).unwrap_or(i64::MAX),
                owner_sig: String::new(),
                updated_at_ms: i64::try_from(record.owner_ts).unwrap_or(i64::MAX),
            });
        }
        for token in v1_tokens {
            let key = (
                token.member_id_hex.clone(),
                token.leaf_index,
                token.platform,
                token.server_pubkey_hex.clone(),
            );
            if !covered.contains(&key) {
                tokens.push(token);
            }
        }
        let member_leaves = member_leaves
            .iter()
            .map(|leaf| (hex::encode(leaf.member.as_slice()), leaf.leaf_index))
            .collect::<Vec<_>>();
        Ok(notifications::group_debug_info(
            settings,
            registration,
            tokens,
            &account.account_id_hex,
            &member_leaves,
            local_leaf_index,
        ))
    }

    pub fn groups(&self, label: &str) -> Result<Vec<AppGroupRecord>, AppError> {
        // Keep overlays aligned with group(); keyed_group_matches_list checks parity.
        self.ensure_account_state(label)?;
        let storage = self.account_storage(label)?;
        let superseded = storage
            .app_storage()
            .list_reinit_continuity_edges()?
            .into_iter()
            .map(|edge| edge.predecessor_group_id_hex)
            .collect::<HashSet<_>>();
        let mut groups = storage
            .app_storage()
            .account_groups(None)?
            .into_iter()
            .filter(|group| !superseded.contains(&group.group_id_hex))
            .map(app_group_from_stored_group)
            .collect::<Result<Vec<_>, _>>()?;
        // Engine-owned leave and disband state can change without an app projection write.
        let pending = storage.pending_leave_requests()?;
        if !pending.is_empty() {
            for group in &mut groups {
                group.stamp_leave_request(pending.get(&group.group_id_hex));
            }
        }
        let disbanding = storage.disbanding_group_ids_hex()?;
        let requests = storage.disband_requests_by_group_hex()?;
        let disbanded = storage
            .list_disband_tombstones()?
            .into_iter()
            .map(|(group_id, _)| hex::encode(group_id.as_slice()))
            .collect::<HashSet<_>>();
        let now_secs = self.wall_now_seconds();
        for group in &mut groups {
            group.disbanding = disbanding.contains(&group.group_id_hex);
            group.disband_request = requests.get(&group.group_id_hex).cloned().map(Into::into);
            group.disbanded = disbanded.contains(&group.group_id_hex);
            if group.reinitialized {
                let wait = storage
                    .app_storage()
                    .reinit_successor_wait(&group.group_id_hex)?;
                group.stamp_reinit_successor_wait(wait.as_ref(), now_secs);
            }
        }
        Ok(groups)
    }

    /// Outstanding durable leave requests for this account, keyed by group id hex
    /// and mapped to when the user asked to leave.
    ///
    /// Reads the engine's own `cgka_leave_requests` rows rather than a
    /// denormalized projection column: the engine clears them from paths that
    /// never notify the app layer (an accepted commit that removed us, hydration
    /// finding the local member gone, a convergence reorg), so a cached copy
    /// would silently go stale.
    pub fn pending_leave_requests(&self, label: &str) -> Result<HashMap<String, u64>, AppError> {
        self.ensure_account_state(label)?;
        Ok(self
            .account_storage(label)?
            .pending_leave_requests()?
            .into_iter()
            .map(|(group_id_hex, request)| (group_id_hex, request.requested_at_ms))
            .collect())
    }

    /// Group invites still pending the local device's confirmation decision.
    ///
    /// This is the invite-policy reconciliation read (mdk#1380): unlike
    /// [`Self::groups`], it touches only the two projection columns the policy
    /// decision needs — never the seen-event window, component blobs, or
    /// disband tables — so a periodic enumeration over an idle session reads
    /// O(pending invites) rows instead of the full account projection.
    ///
    /// A row whose stored ids cannot be decoded is skipped with a privacy-safe
    /// warning (the same policy `routing_for` applies to malformed persisted
    /// group routes): one corrupt row must not disable policy reconciliation
    /// for every valid invite in the account.
    pub fn pending_group_invites(&self, label: &str) -> Result<Vec<PendingGroupInvite>, AppError> {
        self.ensure_account_state(label)?;
        let mut invites = Vec::new();
        for invite in self
            .account_storage(label)?
            .app_storage()
            .pending_confirmation_group_invites()?
        {
            let group_id_hex = invite.group_id_hex.trim().to_ascii_lowercase();
            let Ok(group_id_bytes) = hex::decode(&group_id_hex) else {
                tracing::warn!(
                    target: "marmot_app",
                    method = "pending_group_invites",
                    error_kind = "invalid_persisted_group_record",
                    "skipping malformed persisted pending invite",
                );
                continue;
            };
            let welcomer = match invite.welcomer_account_id_hex.as_deref() {
                Some(welcomer) => {
                    let welcomer = welcomer.trim().to_ascii_lowercase();
                    match hex::decode(&welcomer) {
                        Ok(welcomer) => Some(MemberId::new(welcomer)),
                        Err(_) => {
                            tracing::warn!(
                                target: "marmot_app",
                                method = "pending_group_invites",
                                error_kind = "invalid_persisted_welcomer_record",
                                "skipping malformed persisted pending invite",
                            );
                            continue;
                        }
                    }
                }
                None => None,
            };
            invites.push(PendingGroupInvite {
                group_id: GroupId::new(group_id_bytes),
                welcomer,
            });
        }
        Ok(invites)
    }

    pub fn visible_groups(&self, label: &str) -> Result<Vec<AppGroupRecord>, AppError> {
        self.listed_groups(label, false)
    }

    pub(crate) fn listed_groups(
        &self,
        label: &str,
        include_archived: bool,
    ) -> Result<Vec<AppGroupRecord>, AppError> {
        let blocked = self
            .account_storage(label)?
            .app_storage()
            .block_list_snapshot()?
            .users
            .into_iter()
            .map(|u| u.public_key)
            .collect::<std::collections::HashSet<_>>();
        Ok(self
            .groups(label)?
            .into_iter()
            .filter(|group| {
                (include_archived || !group.archived)
                    && !(group.pending_confirmation
                        && group
                            .welcomer_account_id_hex
                            .as_ref()
                            .is_some_and(|key| blocked.contains(key)))
            })
            .collect())
    }

    pub fn group(
        &self,
        label: &str,
        group_id_hex: &str,
    ) -> Result<Option<AppGroupRecord>, AppError> {
        // Keep overlays aligned with groups(); keyed_group_matches_list checks parity.
        self.ensure_account_state(label)?;
        let storage = self.account_storage(label)?;
        let resolved_hex = storage
            .app_storage()
            .resolve_reinit_lineage_head_hex(group_id_hex)?;
        Self::exact_group_in_storage(&storage, &resolved_hex, self.wall_now_seconds())
    }

    pub(crate) fn exact_group(
        &self,
        label: &str,
        group_id_hex: &str,
    ) -> Result<Option<AppGroupRecord>, AppError> {
        self.ensure_account_state(label)?;
        let storage = self.account_storage(label)?;
        Self::exact_group_in_storage(&storage, group_id_hex, self.wall_now_seconds())
    }

    fn exact_group_in_storage(
        storage: &storage_sqlite::SqliteAccountStorage,
        group_id_hex: &str,
        now_secs: u64,
    ) -> Result<Option<AppGroupRecord>, AppError> {
        let Some(state) = storage.app_storage().account_group_state(group_id_hex)? else {
            return Ok(None);
        };
        let mut group = app_group_from_stored_group(state.group)?;
        group.stamp_leave_request(state.leave_request.as_ref());
        group.stamp_reinit_successor_wait(state.reinit_successor_wait.as_ref(), now_secs);
        group.disbanding = state
            .disband_request
            .as_ref()
            .is_some_and(|request| request.status == DisbandRequestStatus::Pending)
            || state.has_disband_candidates;
        group.disband_request = state.disband_request.map(Into::into);
        group.disbanded = state.disbanded;
        Ok(Some(group))
    }

    /// Write a group's `archived` flag to storage directly. A running account
    /// worker would undo it at its next save of that group's record, so the
    /// runtime calls this only for an account that runs no worker and
    /// otherwise archives through the worker (mdk#178, mdk#3318).
    pub fn set_group_archived(
        &self,
        label: &str,
        group_id_hex: &str,
        archived: bool,
    ) -> Result<AppGroupRecord, AppError> {
        self.ensure_account_state(label)?;
        let resolved_hex = self.resolve_reinit_lineage_head_hex_rw(label, group_id_hex)?;
        let mut state = self.load_state(label)?;
        let group = state
            .groups
            .get_hex_mut(&resolved_hex)
            .ok_or_else(|| AppError::UnknownGroup(group_id_hex.to_owned()))?;
        group.archived = archived;
        let group = group.clone();
        self.save_state_delta_clearing_local_group_deletion_frontiers_and_acking_application_events(
            &AccountState {
                label: state.label,
                seen_events: Vec::new(),
                last_transport_timestamp: state.last_transport_timestamp,
                groups: vec![group.clone()].into(),
            },
            &[],
            &[],
            None,
        )?;
        // No-worker archive writes bypass the sync checkpoint's foreign-commit
        // check, so keep invalidating the account's warmed chat list here so
        // concurrent changes from another connection surface on the next read.
        self.invalidate_chat_list_projection(label);
        Ok(group)
    }

    /// Refuse to open the session of an account that holds or is joining a
    /// device group while device groups are off (mdk#3012): a root opened by
    /// a process with `device_groups` false, such as a push extension built
    /// against an older library or one that turns them off.
    /// That process could only refuse the device group's messages, and
    /// reading one spends it for every opener of the account. Its drain
    /// would also settle the device group's staged commits and queued
    /// intents without the support they need: a staged commit, with no route
    /// to publish it, is rolled back while its stored fanout still sends it.
    /// So nothing of the account is hydrated, drained or sent here; an app
    /// with device groups on opens it.
    ///
    /// The account is refused while the engine holds a group a device-group
    /// row names, or waits on a link's Welcome it can still accept. Every
    /// device group's row is written before the engine writes anything of it.
    /// A row left by a creation that never reached the engine, or by a wait
    /// that ran out, names nothing the engine can still hold or join, so it
    /// refuses nothing, and this open's reconciliation drops it.
    fn refuse_device_group_without_support(&self, label: &str) -> Result<(), AppError> {
        use cgka_traits::storage::{DeviceGroupWelcomeStorage as _, GroupStorage as _};
        if self.device_groups_enabled() {
            return Ok(());
        }
        let storage = self.account_storage(label)?;
        let now = self.wall_now_seconds();
        // The engine accepts a link's Welcome only before its wait ends.
        let waiting = storage
            .device_group_welcome_expectations()?
            .iter()
            .any(|expected| now < expected.expires_at);
        if waiting {
            return Err(AppError::ExperimentalDeviceGroupsRequired);
        }
        for record in storage.app_storage().device_groups()? {
            let group_id = GroupId::new(hex::decode(&record.group_id_hex)?);
            match storage.get_group(&group_id) {
                Ok(_) => return Err(AppError::ExperimentalDeviceGroupsRequired),
                Err(cgka_traits::StorageError::NotFound) => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    fn open_account(
        &self,
        label: &str,
        relay_plane: &MarmotRelayPlane,
        defer_group_hydration: bool,
    ) -> Result<OpenAppAccount, AppError> {
        let account = self.account_home().account(label)?;
        // Account refs may be labels, hex pubkeys, or npubs. Ownership is keyed
        // by the canonical stored label so aliases cannot open a second engine.
        let label = account.label.as_str();
        self.refuse_device_group_without_support(label)?;
        let session_guard = self.acquire_account_session(label)?;
        let state = self.load_state(label)?;
        let recovery_storage = self.account_storage(label)?;
        // Retain the local cursor guard until fallible conversion/import runs
        // with current routing. Reopen never recreates old jobs.
        let delivery_overflow_recovery_pending = {
            let app = recovery_storage.app_storage();
            !app.recovery_loss_snapshot(label, storage_sqlite::RecoveryLossCause::Queue)?
                .is_empty()
                || !app
                    .recovery_loss_snapshot(
                        label,
                        storage_sqlite::RecoveryLossCause::NotificationConsumer,
                    )?
                    .is_empty()
        };
        let signer = self.account_signer_for_summary(&account)?;
        let pq_seed = self
            .account_home()
            .ensure_pq_identity_seed(&account.label)?;
        let account_id = MemberId::new(hex::decode(&account.account_id_hex)?);
        let nostr_signer = signer.as_nostr_signer();
        let entropy = Arc::new(cgka_traits::OsEntropy);
        #[cfg(any(test, feature = "test-support"))]
        let clock: Arc<dyn marmot_session::WallClock> = match &self.inner.test_session_clock {
            Some(clock) => Arc::new(clock.clone()),
            None => Arc::new(cgka_traits::SystemWallClock),
        };
        #[cfg(not(any(test, feature = "test-support")))]
        let clock: Arc<dyn marmot_session::WallClock> = Arc::new(cgka_traits::SystemWallClock);
        let peeler: Box<dyn cgka_traits::peeler::TransportPeeler> =
            Box::new(NostrMlsPeeler::new(entropy.clone(), clock.clone()));
        #[cfg(test)]
        let audit_v5_peel_slot = self
            .inner
            .audit_v5_peel_slot
            .as_ref()
            .filter(|(selected, _)| selected == label)
            .map(|(_, slot)| slot.clone())
            .unwrap_or_else(|| Arc::new(Mutex::new(client::audit_v5_probe::PeelSlot::default())));
        #[cfg(not(test))]
        let audit_v5_peel_slot = Arc::new(Mutex::new(client::audit_v5_probe::PeelSlot::default()));
        let pairing_inbox = if self.device_groups_enabled() {
            Some(client::device_pairing::PairingInbox::new(
                PublicKey::from_hex(&account.account_id_hex)
                    .map_err(|_| AppError::InvalidPublicKey)?,
            ))
        } else {
            None
        };
        let app_storage = self.account_storage(label)?.app_storage();
        let session_path = self.account_dir(label).join(SESSION_DB_FILE);
        // The engine gets its own connection to `session.sqlite`, which no
        // cache holds. Open and register it under storage-open admission so
        // `close_storage` reaches it while this open is in flight and while
        // the worker later runs on it (mdk#2323).
        let (engine_storage, engine_storage_open) = {
            let lifecycle = self.begin_storage_open("account session")?;
            // load_state/account_storage above completed the first database
            // open. Serialize any remaining key-migration probe with other
            // openers.
            let lock = sqlcipher::database_open_lock(&session_path);
            let database = lock.lock();
            let session_key = if let AccountSigner::Local(keys) = &signer {
                self.sqlcipher_key_locked(label, keys, &database, SqlcipherDatabaseKind::Session)?
            } else {
                self.external_sqlcipher_key(
                    label,
                    &account.account_id_hex,
                    &database,
                    SqlcipherDatabaseKind::Session,
                )?
            };
            let started = Instant::now();
            let storage = SqliteAccountStorage::open_encrypted(&session_path, &session_key)?;
            self.inner
                .root_closers
                .register(&lifecycle, storage.closer());
            (storage, started.elapsed())
        };
        let sealer: Arc<dyn cgka_traits::peeler::InboxSealer> =
            Arc::new(client::audit_v5_probe::ProbeSealer {
                inner: NostrInboxSealer::new(nostr_signer.clone(), clock.clone())
                    .with_welcome_wrap_key_source(Arc::new(engine_storage.clone()))
                    .with_welcome_receive_policy(self.inner.config.welcome_receive_policy),
                slot: audit_v5_peel_slot.clone(),
                storage: app_storage.clone(),
                account_storage: Some(engine_storage.clone()),
                pairing: pairing_inbox.clone(),
            });
        // Optional forensic audit log. Enable `AuditLogSettings` before opening
        // an account session to record per-account/device JSONL at
        // `<account_dir>/audit-<engine_id>-v5.jsonl`. The v5 schema contains
        // privacy-safe derived values only: obfuscated identifiers, digests,
        // lengths, counts, reduced convergence data, and typed outcomes.
        let mut session_config = SessionConfig::with_storage(
            engine_storage.clone(),
            engine_storage_open,
            account_id.as_slice().to_vec(),
            peeler,
            sealer,
        )
        .account_identity_proof_signer(signer.as_proof_signer())
        .account_identity_proof_v3_signer(signer.as_v3_proof_signer(*pq_seed, entropy.clone()))
        .welcome_author_block_checker(Arc::new(app_storage))
        .maintenance_sources(clock.clone(), entropy)
        .feature_registry(app_feature_registry())
        .supported_app_components(self.supported_app_component_ids());
        #[cfg(any(test, feature = "test-support"))]
        if let Some(clock) = &self.inner.test_session_clock {
            session_config = session_config.convergence_clock_for_test(Arc::new(clock.clone()));
        }
        if !self.inner.config.supported_ciphersuites.is_empty() {
            session_config = session_config
                .supported_ciphersuites(self.inner.config.supported_ciphersuites.clone());
        }
        if defer_group_hydration {
            session_config = session_config.defer_group_hydration();
        }
        // Production uses the protocol-pinned convergence policy (SessionConfig's
        // default). Only an explicit test-policy build may change it; normal
        // debug and release builds ignore the knob (mdk#970).
        if let Some(ms) = self.inner.config.dev_settlement_quiescence_ms {
            if cfg!(feature = "test-policy-overrides") {
                session_config = session_config.convergence_policy(CanonicalizationPolicy {
                    settlement_quiescence_ms: ms,
                    ..CanonicalizationPolicy::default()
                });
            } else {
                tracing::warn!(
                    target: "marmot_app",
                    method = "open_account",
                    "ignoring dev_settlement_quiescence_ms without test-policy-overrides; pinned v1 policy required"
                );
            }
        }
        let audit_log_enabled = match self.audit_log_settings() {
            Ok(settings) => settings.enabled,
            Err(e) => {
                tracing::warn!(
                    target: "marmot_app",
                    method = "open_account",
                    error_kind = e.privacy_safe_kind(),
                    "failed to read forensic audit log settings; continuing without audit logging"
                );
                false
            }
        };
        let audit_slot = self.audit_recorder_slot(label);
        let mut audit_registration = audit_slot.lock().unwrap_or_else(|p| p.into_inner());
        if audit_log_enabled && let Some(recorder) = self.open_audit_recorder(label, &account_id) {
            session_config = session_config.recorder(recorder);
        }
        self.ensure_strict_cutover_replacement_intent_before_session_open(label)?;
        // The session opens before the transport is built, as it always has:
        // building the adapter registers the account's delivery route.
        let mut transport = None;
        let mut runtime = AccountDeviceRuntime::open(session_config, || {
            let publish_client =
                self.relay_client_for_account_id(&account.account_id_hex, nostr_signer.clone());
            let recovery_storage = self.account_storage(label)?;
            let recovery_label = label.to_owned();
            let recovery_clock = clock.clone();
            let recovery_marker: transport_nostr::AccountDeliveryRecoveryMarker =
                Arc::new(move |marker_token, dropped, earliest_created_at, routes| {
                    let routes = routes.map(|routes| {
                        routes
                            .iter()
                            .map(|(route, earliest)| (reconciliation_route(*route), *earliest))
                            .collect::<Vec<_>>()
                    });
                    recovery_storage
                        .app_storage()
                        .record_account_recovery_loss_routed(
                            &recovery_label,
                            storage_sqlite::RecoveryLossCause::Queue,
                            marker_token,
                            dropped,
                            recovery_clock.now().0,
                            earliest_created_at,
                            routes.as_deref(),
                        )
                        .map_err(|error| {
                            if error.is_closed() {
                                transport_nostr::AccountDeliveryRecoveryMarkerError::Closed
                            } else {
                                transport_nostr::AccountDeliveryRecoveryMarkerError::Retryable
                            }
                        })
                });
            let spill_storage = self.account_storage(label)?;
            let spill_clock = clock.clone();
            #[cfg(any(test, feature = "test-support"))]
            let spill_normalize_received_at = self.inner.test_session_clock.is_some();
            let spill_store: transport_nostr::AccountDeliverySpillStore =
                Arc::new(move |deliveries| {
                    let now = spill_clock.now();
                    #[cfg(any(test, feature = "test-support"))]
                    let normalized = if spill_normalize_received_at {
                        Some(
                            deliveries
                                .iter()
                                .cloned()
                                .map(|mut delivery| {
                                    delivery.received_at = now;
                                    delivery
                                })
                                .collect::<Vec<_>>(),
                        )
                    } else {
                        None
                    };
                    #[cfg(any(test, feature = "test-support"))]
                    let deliveries = normalized.as_deref().unwrap_or(deliveries);
                    spill_storage
                        .app_storage()
                        .spill_account_deliveries(
                            deliveries,
                            client::delivery_spill::ACCOUNT_DELIVERY_SPILL_LIMITS,
                            now.0,
                        )
                        .map(|dispositions| {
                            dispositions
                                .into_iter()
                                .map(client::delivery_spill::plane_spill_disposition)
                                .collect()
                        })
                        .map_err(|error| {
                            if error.is_closed() {
                                transport_nostr::AccountDeliveryRecoveryMarkerError::Closed
                            } else {
                                transport_nostr::AccountDeliveryRecoveryMarkerError::Retryable
                            }
                        })
                });
            let adapter = relay_plane
                .account_adapter_with_recovery_marker(
                    account_id.clone(),
                    publish_client,
                    Some(recovery_marker),
                    Some(spill_store),
                )
                .with_event_limits(self.relay_event_limits())
                .with_publish_gate(self.account_publish_gate(&account.account_id_hex));
            // The router spills what a raised cursor alone stopped a restart from
            // fetching again, measured from this persisted floor.
            adapter.open_transport_cursor(state.last_transport_timestamp);

            let key_packages = AppKeyPackagePublisher {
                app: self.clone(),
                account_label: label.to_owned(),
                signer: signer.clone(),
            };
            let routing = self.routing_for(&state)?;
            transport = Some((adapter.clone(), routing.clone()));
            Ok::<_, AppError>((adapter, routing, key_packages))
        })?;
        *audit_registration = Some(runtime.audit_recorder().downgrade());
        drop(audit_registration);
        let (adapter, routing) = transport.expect("an opened runtime built its transport");
        if let Some(timing) = dev_maintenance_timing(&self.inner.config) {
            runtime = runtime.with_maintenance_timing(timing);
        }
        // An admin's device turns account-devices on in each group that can
        // take it, unasked, while this device uses several devices per account
        // (account-devices-v1.md, "Activation in an existing group").
        runtime.set_account_devices_auto_activation(self.device_groups_enabled());
        // An admin's device upgrades the groups of the configured tiers to the
        // strongest configured ciphersuite (mdk#3976); with only `0x0001`
        // configured there is nothing to upgrade to.
        runtime.set_reinit_auto_upgrade_tiers(self.inner.config.reinit_auto_upgrade_tiers);
        // Wire the host Blossom uploader and inline threshold into the session
        // runtime so all Welcome producers (founding create, direct &
        // engine-queued invites, ReInit Phase 2, and AddOwnAccountDevices)
        // share one unified Policy A tree-delivery coordinator.
        let blossom_http_transport = {
            #[cfg(test)]
            {
                self.inner
                    .test_blossom_transport
                    .clone()
                    .unwrap_or_else(|| {
                        crate::media::BlossomHttpTransport::new(
                            self.allow_loopback_blob_endpoints(),
                        )
                    })
            }
            #[cfg(not(test))]
            {
                crate::media::BlossomHttpTransport::new(self.allow_loopback_blob_endpoints())
            }
        };
        let ratchet_tree_custody_changed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        #[cfg(test)]
        let has_test_blossom_transport = self.inner.test_blossom_transport.is_some();
        #[cfg(not(test))]
        let has_test_blossom_transport = false;
        if !self.inner.suppress_live_blossom_ratchet_tree_uploads || has_test_blossom_transport {
            runtime.set_ratchet_tree_uploader(Some(Arc::new(
                crate::client::ratchet_tree_custody::AppRatchetTreeBlobUploader::new(
                    self,
                    blossom_http_transport.clone(),
                    Arc::clone(&ratchet_tree_custody_changed),
                ),
            )));
        }
        runtime.set_ratchet_tree_inline_threshold_bytes(self.ratchet_tree_inline_threshold_bytes());
        Ok(OpenAppAccount {
            runtime: Box::new(runtime),
            engine_storage,
            audit_v5_peel_slot,
            pairing_inbox,
            session_guard,
            adapter,
            routing,
            state,
            delivery_overflow_recovery_pending,
            signer: nostr_signer,
            blossom_http_transport,
            ratchet_tree_custody_changed,
        })
    }

    fn acquire_account_session(&self, label: &str) -> Result<AppAccountSessionGuard, AppError> {
        let mut owners = self
            .inner
            .account_session_owners
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !owners.insert(label.to_owned()) {
            return Err(AppError::AccountSessionBusy);
        }
        Ok(AppAccountSessionGuard {
            label: label.to_owned(),
            owners: self.inner.account_session_owners.clone(),
        })
    }

    fn routing_for(&self, state: &AccountState) -> Result<AppTransportRouting, AppError> {
        let mut inbox_routes = HashMap::new();
        for profile in self.profiles()? {
            inbox_routes.insert(
                MemberId::new(hex::decode(profile.account_id_hex)?),
                Ok(profile
                    .inbox_endpoints
                    .into_iter()
                    .map(TransportEndpoint)
                    .collect()),
            );
        }
        for entry in self.directory().directory_entries()? {
            inbox_routes
                .entry(MemberId::new(hex::decode(&entry.account_id_hex)?))
                .or_insert_with(|| self.discovered_inbox_route(entry.relay_lists.inbox));
        }

        let account = self.account_home().account(&state.label)?;
        let account_storage = self.account_storage(&state.label)?;
        let disbanded_group_ids = account_storage
            .list_disband_tombstones()?
            .into_iter()
            .map(|(group_id, _)| hex::encode(group_id.as_slice()))
            .collect::<HashSet<_>>();
        let relay_lists = self
            .directory()
            .account_relay_list_status_for_account_id(&account.account_id_hex)?;
        let mut group_routes = Vec::new();
        for group in &state.groups {
            let Ok(group_id_bytes) = hex::decode(&group.group_id_hex) else {
                tracing::warn!(
                    target: "marmot_app",
                    method = "routing_for",
                    error_kind = "invalid_persisted_route_identifier",
                    "skipping malformed persisted group route",
                );
                continue;
            };
            let group_id = GroupId::new(group_id_bytes);
            // Live MLS state is deleted on disband, so the app-owned tombstone
            // is the only readable terminal marker here: at a deferred open
            // (mdk#1161) every engine group record answers `GroupNotHydrated`.
            // Departures are reconciled against the engine record instead, in
            // `reconcile_hydrated_account_state`.
            if group.reinitialized
                || disbanded_group_ids.contains(&hex::encode(group_id.as_slice()))
            {
                continue;
            }
            match group.transport_subscriptions(&group_id) {
                Ok(subscriptions) => group_routes.extend(subscriptions),
                Err(_) => tracing::warn!(
                    target: "marmot_app",
                    method = "routing_for",
                    error_kind = "invalid_persisted_group_route",
                    "skipping malformed persisted group route",
                ),
            }
        }

        Ok(AppTransportRouting::new(AppRoutingState {
            local_inbox_endpoints: self.account_inbox_endpoints(&state.label, &relay_lists),
            key_package_endpoints: self.key_package_endpoints(&state.label, &relay_lists)?,
            inbox_routes,
            group_routes,
            required_acks: 1,
        }))
    }

    /// One member's inbox route, by the same precedence as `routing_for`: a
    /// local account's own inbox, else the safe inbox of its directory entry.
    fn member_inbox_route(&self, account_id_hex: &str) -> Result<InboxRoute, AppError> {
        let local = self
            .account_home()
            .accounts()?
            .into_iter()
            .find(|account| account.account_id_hex == account_id_hex);
        if let Some(account) = local {
            let profile = self.profile_for_account(account);
            return Ok(Ok(profile
                .inbox_endpoints
                .into_iter()
                .map(TransportEndpoint)
                .collect()));
        }
        Ok(self
            .directory()
            .directory_entry_for_account_id(account_id_hex)?
            .map_or(Err(MissingInboxRouteCause::NoList), |entry| {
                self.discovered_inbox_route(entry.relay_lists.inbox)
            }))
    }

    /// The route a directory entry's inbox list gives: its relays that pass
    /// the host-safety rule and the retired-relay denylist, or why there are
    /// none.
    fn discovered_inbox_route(&self, list: AccountRelayListState) -> InboxRoute {
        if list.relays.is_empty() {
            // A signed list that names no relay is known empty; with no event
            // behind it, nothing is known.
            return Err(if list.created_at > 0 {
                MissingInboxRouteCause::EmptyList
            } else {
                MissingInboxRouteCause::NoList
            });
        }
        let endpoints = self.retain_safe_discovered_endpoints(
            list.relays.into_iter().map(TransportEndpoint).collect(),
            "directory inbox routing",
        );
        if endpoints.is_empty() {
            Err(MissingInboxRouteCause::NoneUsable)
        } else {
            Ok(endpoints)
        }
    }

    fn latest_key_package(&self, label: &str) -> Result<KeyPackage, AppError> {
        let path = self.key_package_record_path(label);
        if !path.exists() {
            return Err(AppError::MissingKeyPackage {
                account: label.to_owned(),
                reason: MissingKeyPackageReason::NotFound,
            });
        }
        let record: KeyPackageRecord = read_json(path)?;
        let key_package = key_package_from_hex_with_optional_source(
            &record.key_package_hex,
            &record.key_package_event_id,
        )?;
        let metadata = key_package_metadata(&key_package)
            .map_err(|error| AppError::InvalidKeyPackageEvent(error.to_string()))?;
        Ok(key_package.with_protocol_profile(metadata.protocol_profile))
    }

    /// Best-effort public-event cleanup after the session has already
    /// transactionally removed the matching non-current private bundle.
    ///
    /// A failed relay deletion deliberately leaves the cache record in place:
    /// the current replacement then reuses the same replaceable-event `d`
    /// slot, superseding the legacy event wherever the deletion was missed.
    /// If replacement publication also fails, the next account open retries
    /// from the unchanged cache.
    async fn retire_cached_non_current_key_package(&self, label: &str) -> bool {
        let path = self.key_package_record_path(label);
        let record = match read_json::<KeyPackageRecord>(&path) {
            Ok(record) => record,
            Err(AppError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
                return false;
            }
            Err(error) => {
                tracing::warn!(
                    target: "marmot_app::key_packages",
                    method = "retire_cached_non_current_key_package",
                    error_kind = error.privacy_safe_kind(),
                    "could not classify cached key package after strict cutover"
                );
                if !self.mark_key_package_cutover_replacement_pending(label) {
                    return false;
                }
                match fs::remove_file(&path) {
                    Ok(()) => {}
                    Err(remove_error) if remove_error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(remove_error) => tracing::warn!(
                        target: "marmot_app::key_packages",
                        method = "retire_cached_non_current_key_package",
                        error_kind = AppError::from(remove_error).privacy_safe_kind(),
                        "could not remove invalid key package cache"
                    ),
                }
                return true;
            }
        };
        // Current means what the session keeps: a current-profile bundle for
        // this account. One that only lacks a newly supported component is
        // still joinable, so it is not deleted here; the runtime replaces it
        // in its slot and keeps the old key for the grace.
        let is_current = key_package_from_hex_with_optional_source(
            &record.key_package_hex,
            &record.key_package_event_id,
        )
        .ok()
        .and_then(|key_package| key_package_metadata(&key_package).ok())
        .is_some_and(|metadata| {
            metadata.protocol_profile == cgka_traits::group::ProtocolProfile::Current
                && metadata.credential_identity_hex == record.account_id_hex
        });
        if is_current {
            return false;
        }
        if !self.mark_key_package_cutover_replacement_pending(label) {
            return false;
        }

        if record.key_package_event_id.is_empty() {
            match fs::remove_file(path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => tracing::warn!(
                    target: "marmot_app::key_packages",
                    method = "retire_cached_non_current_key_package",
                    error_kind = AppError::from(error).privacy_safe_kind(),
                    "could not remove unpublished non-current key package cache"
                ),
            }
            return true;
        }

        match self
            .delete_key_package_event(label, &record.key_package_event_id, Vec::new())
            .await
        {
            Ok(accepted) => tracing::info!(
                target: "marmot_app::key_packages",
                method = "retire_cached_non_current_key_package",
                relay_accept_count = accepted,
                "retired cached non-current key package event"
            ),
            Err(error) => tracing::warn!(
                target: "marmot_app::key_packages",
                method = "retire_cached_non_current_key_package",
                error_kind = error.privacy_safe_kind(),
                "could not delete cached non-current key package event; current replacement will supersede its slot"
            ),
        }
        true
    }

    fn key_package_cutover_replacement_pending_path(&self, label: &str) -> PathBuf {
        self.key_package_cache_dir()
            .join(KEY_PACKAGE_DIR)
            .join(format!("{label}.capability-refresh-v1-replacement-pending"))
    }

    fn key_package_cutover_scan_complete_path(&self, label: &str) -> PathBuf {
        self.key_package_cache_dir()
            .join(KEY_PACKAGE_DIR)
            .join(format!("{label}.capability-refresh-v1-relay-scan-complete"))
    }

    fn key_package_cutover_replacement_pending(&self, label: &str) -> bool {
        self.key_package_cutover_replacement_pending_path(label)
            .exists()
    }

    fn mark_key_package_cutover_replacement_pending(&self, label: &str) -> bool {
        let path = self.key_package_cutover_replacement_pending_path(label);
        let result = path
            .parent()
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "cutover marker has no parent directory",
                )
            })
            .and_then(fs_private::create_dir_all_private)
            .and_then(|()| fs_private::write_private(&path, b"pending\n"));
        match result {
            Ok(()) => true,
            Err(error) => {
                tracing::warn!(
                    target: "marmot_app::key_packages",
                    method = "mark_key_package_cutover_replacement_pending",
                    error_kind = AppError::from(error).privacy_safe_kind(),
                    "could not persist key package cutover replacement intent"
                );
                false
            }
        }
    }

    fn clear_key_package_cutover_replacement_pending(&self, label: &str) {
        let path = self.key_package_cutover_replacement_pending_path(label);
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => tracing::warn!(
                target: "marmot_app::key_packages",
                method = "clear_key_package_cutover_replacement_pending",
                error_kind = AppError::from(error).privacy_safe_kind(),
                "could not clear completed key package replacement intent"
            ),
        }
    }

    /// Remove compatibility artifacts that live outside the account directory.
    /// Account-home deletion cannot otherwise make setup rollback complete.
    fn remove_account_key_package_artifacts(&self, label: &str) -> Result<(), AppError> {
        for path in [
            self.key_package_record_path(label),
            self.key_package_cutover_replacement_pending_path(label),
            self.key_package_cutover_scan_complete_path(label),
        ] {
            match fs::remove_file(path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    pub fn local_key_package_records(
        &self,
        label: &str,
        owned_key_packages: Vec<KeyPackage>,
    ) -> Result<Vec<AccountKeyPackageRecord>, AppError> {
        let lifecycles = self
            .account_storage(label)?
            .list_key_package_lifecycles()?
            .into_iter()
            .collect::<std::collections::BTreeMap<_, _>>();
        Ok(self
            .project_local_account_key_package_inventory(label, owned_key_packages, &lifecycles)?
            .into_iter()
            .map(|entry| entry.record)
            .collect())
    }

    /// Local inventory from one consistent ownership-and-lifecycle snapshot.
    ///
    /// Both new inventory entrypoints use this so a concurrent rotation cannot
    /// pair a pre-rotation owned set with a post-rotation lifecycle.
    pub(crate) fn local_account_key_package_inventory_snapshot(
        &self,
        label: &str,
    ) -> Result<Vec<AccountKeyPackageInventoryEntry>, AppError> {
        let (owned_key_packages, lifecycles) =
            self.capture_local_key_package_ownership_and_lifecycle(label)?;
        self.project_local_account_key_package_inventory(label, owned_key_packages, &lifecycles)
    }

    fn capture_local_key_package_ownership_and_lifecycle(
        &self,
        label: &str,
    ) -> Result<
        (
            Vec<KeyPackage>,
            std::collections::BTreeMap<u16, cgka_traits::KeyPackageLifecycleState>,
        ),
        AppError,
    > {
        let storage = self.account_storage(label)?;
        cgka_traits::StorageProvider::with_read_snapshot(&storage, |storage| {
            let owned = marmot_session::durably_owned_key_packages(
                storage,
                cgka_traits::group::ProtocolProfile::Current,
            )
            .map_err(marmot_session::SessionError::from)?;
            #[cfg(test)]
            self.run_inventory_snapshot_between_reads_for_test();
            let lifecycles = storage.list_key_package_lifecycles()?.into_iter().collect();
            Ok((owned, lifecycles))
        })
    }

    fn project_local_account_key_package_inventory(
        &self,
        label: &str,
        owned_key_packages: Vec<KeyPackage>,
        lifecycles: &std::collections::BTreeMap<u16, cgka_traits::KeyPackageLifecycleState>,
    ) -> Result<Vec<AccountKeyPackageInventoryEntry>, AppError> {
        let account = self.account_home().account(label)?;
        let legacy_record = read_json::<KeyPackageRecord>(self.key_package_record_path(label)).ok();
        let source_relays = self.account_nip65_relays(label).unwrap_or_default();
        let mut entries = Vec::with_capacity(owned_key_packages.len());

        for key_package in owned_key_packages {
            let metadata = key_package_metadata(&key_package)
                .map_err(|error| AppError::InvalidKeyPackageEvent(error.to_string()))?;
            let key_package_ref = hex::decode(&metadata.key_package_ref_hex)?;
            let lifecycle = lifecycles.get(&metadata.ciphersuite);
            let local_state = crate::key_package_records::owned_key_package_local_state(
                &key_package_ref,
                lifecycle,
            );
            let mut key_package_id = metadata.key_package_ref_hex.clone();
            let mut key_package_event_id = String::new();
            let mut published_at = 0;

            if let Some(lifecycle) = lifecycle {
                if lifecycle.current_key_package_ref.as_deref() == Some(&key_package_ref) {
                    key_package_id = lifecycle.stable_slot_id.clone();
                    key_package_event_id = lifecycle
                        .authored_event_id
                        .as_ref()
                        .map(|id| hex::encode(id.as_slice()))
                        .unwrap_or_default();
                    published_at = lifecycle
                        .authored_event_created_at
                        .map(|created_at| created_at.0)
                        .unwrap_or_default();
                } else if let Some(pending) = lifecycle
                    .pending_replacement
                    .as_ref()
                    .filter(|pending| pending.key_package_ref == key_package_ref)
                {
                    key_package_id = lifecycle.stable_slot_id.clone();
                    key_package_event_id = pending
                        .signed_event
                        .as_ref()
                        .map(|event| hex::encode(event.id.as_slice()))
                        .unwrap_or_default();
                    published_at = pending
                        .signed_event
                        .as_ref()
                        .map(|event| event.created_at.0)
                        .unwrap_or(pending.authored_created_at.0);
                } else if let Some(retained) = lifecycle
                    .retained_private_material
                    .iter()
                    .find(|retained| retained.key_package_ref == key_package_ref)
                {
                    key_package_id = lifecycle.stable_slot_id.clone();
                    published_at = retained.replaced_at.0;
                }
            }

            if let Some(legacy) = legacy_record
                .as_ref()
                .filter(|legacy| legacy.key_package_ref_hex == metadata.key_package_ref_hex)
            {
                if key_package_id == metadata.key_package_ref_hex {
                    key_package_id = legacy.key_package_id.clone();
                }
                if key_package_event_id.is_empty() {
                    key_package_event_id = legacy.key_package_event_id.clone();
                }
                if published_at == 0 {
                    published_at = legacy.published_at;
                }
            }

            entries.push(AccountKeyPackageInventoryEntry {
                record: AccountKeyPackageRecord {
                    account_label: Some(account.label.clone()),
                    account_id_hex: account.account_id_hex.clone(),
                    key_package_id,
                    key_package_ref_hex: metadata.key_package_ref_hex,
                    key_package_event_id,
                    published_at,
                    key_package_bytes: key_package.bytes().len(),
                    source_relays: source_relays.clone(),
                    local: true,
                    relay: false,
                },
                local_state,
            });
        }
        Ok(entries)
    }

    pub(crate) async fn fetch_validated_account_key_package_records(
        &self,
        label: &str,
        bootstrap_relays: Vec<TransportEndpoint>,
        method: &'static str,
    ) -> Result<Vec<AccountKeyPackageRecord>, AppError> {
        Ok(self
            .fetch_validated_account_key_packages(label, bootstrap_relays, method)
            .await?
            .into_iter()
            .map(account_key_package_record_from_fetched)
            .collect())
    }

    /// The account's published KeyPackages, each validated, oldest first.
    pub(crate) async fn fetch_validated_account_key_packages(
        &self,
        label: &str,
        bootstrap_relays: Vec<TransportEndpoint>,
        method: &'static str,
    ) -> Result<Vec<nostr_directory::FetchedKeyPackage>, AppError> {
        let (account_id_hex, source_relays, _) = self
            .account_key_package_source_relays(label, bootstrap_relays)
            .await?;
        let mut relay_records = self
            .directory()
            .fetch_key_package_events_for_account_id(&account_id_hex, &source_relays)
            .await?;
        sort_directory_records(&mut relay_records);
        let mut packages = Vec::new();
        for record in relay_records {
            match key_package_from_record(record) {
                Ok(fetched) => packages.push(fetched),
                Err(err) => {
                    tracing::warn!(
                        target: "marmot_app::key_packages",
                        method = method,
                        error_kind = err.privacy_safe_kind(),
                        "skipping invalid key package event while listing account packages"
                    );
                }
            }
        }
        Ok(packages)
    }

    /// Read every KeyPackage slot of the account for new sign-ins (mdk#2628
    /// 3.2), from the relays its KeyPackages are listed from, under the
    /// inviter's rules, and `own_slot` on its own (3.4). A read of the
    /// configured directory relays, when the account lists none, is never
    /// complete: they need not be where its KeyPackages are.
    pub(crate) async fn read_account_key_package_slots(
        &self,
        label: &str,
        own_slot: Option<&str>,
    ) -> Result<nostr_directory::AccountKeyPackageSlots, AppError> {
        let account_id_hex = self.account_home().account(label)?.account_id_hex;
        read_account_key_package_slots(
            &self.directory(),
            &self.inner.relay_plane,
            &account_id_hex,
            own_slot,
            None,
        )
        .await
        .expect("an uncancelled read returns its result")
    }

    /// Like [`Self::read_account_key_package_slots`], also returning the raw
    /// fetched kind-30443 and kind-5 records so device pairing can refuse
    /// unsupported-ciphersuite requests immediately.
    pub(crate) async fn read_account_key_package_slots_with_records(
        &self,
        label: &str,
    ) -> Result<
        (
            nostr_directory::AccountKeyPackageSlots,
            Vec<transport_nostr::DirectoryRelayEventRecord>,
        ),
        AppError,
    > {
        let (account_id_hex, source_relays, listed) = self
            .account_key_package_source_relays(label, Vec::new())
            .await?;
        let (mut slots, mut records) = self
            .directory()
            .read_account_key_package_slots_with_records(&account_id_hex, &source_relays)
            .await?;
        slots.complete &= listed;
        sort_directory_records(&mut records);
        Ok((slots, records))
    }

    /// The account id, the relays its KeyPackages are listed from, and
    /// whether those are the account's own listed relays rather than the
    /// configured directory relays it falls back to.
    async fn account_key_package_source_relays(
        &self,
        label: &str,
        bootstrap_relays: Vec<TransportEndpoint>,
    ) -> Result<(String, Vec<TransportEndpoint>, bool), AppError> {
        let account_id_hex = self.account_home().account(label)?.account_id_hex;
        let (source_relays, listed) = key_package_source_relays(
            &self.directory(),
            &self.inner.relay_plane,
            &account_id_hex,
            bootstrap_relays,
            None,
        )
        .await?
        .expect("an uncancelled lookup returns its relays");
        Ok((account_id_hex, source_relays, listed))
    }

    pub async fn account_key_package_records(
        &self,
        label: &str,
        bootstrap_relays: Vec<TransportEndpoint>,
        owned_key_packages: Vec<KeyPackage>,
    ) -> Result<Vec<AccountKeyPackageRecord>, AppError> {
        let mut packages = self.local_key_package_records(label, owned_key_packages)?;
        packages.extend(
            self.fetch_validated_account_key_package_records(
                label,
                bootstrap_relays,
                "account_key_package_records",
            )
            .await?,
        );
        Ok(merge_key_package_records(packages))
    }

    pub async fn account_key_package_relay_events(
        &self,
        label: &str,
        bootstrap_relays: Vec<TransportEndpoint>,
    ) -> Result<Vec<AccountKeyPackageRelayEvent>, AppError> {
        let packages = self
            .fetch_validated_account_key_package_records(
                label,
                bootstrap_relays,
                "account_key_package_relay_events",
            )
            .await?;
        Ok(account_key_package_relay_events_from_records(packages))
    }

    /// Ask each of `source_relays`, or the account's KeyPackage relays when
    /// none is given, to delete a KeyPackage event, and wait for all of them.
    /// Returns how many accepted. Fails when none did, and also when the local
    /// record of a deleted event cannot be removed.
    pub async fn delete_key_package_event(
        &self,
        label: &str,
        event_id_hex: &str,
        source_relays: Vec<TransportEndpoint>,
    ) -> Result<usize, AppError> {
        let account = self.account_home().account(label)?;
        let signer = self.account_signer_for_summary(&account)?;
        let account_id_hex = account.account_id_hex;
        let account_id = MemberId::new(hex::decode(&account_id_hex)?);
        let event_id_hex = parse_key_package_event_id_hex(event_id_hex)?;
        let endpoints = if source_relays.is_empty() {
            let relay_lists = self
                .directory()
                .account_relay_list_status_for_account_id(&account_id_hex)?;
            self.key_package_endpoints(label, &relay_lists)?
        } else {
            source_relays
        };
        if endpoints.is_empty() {
            return Err(AppError::MissingRelayLists(vec![
                MissingRelayListKind::Nip65,
            ]));
        }
        let endpoints = self
            .inner
            .relay_plane
            .sanitize_relay_endpoints(endpoints, "key package deletion publish")
            .map_err(cgka_traits::TransportAdapterError::Publish)?;
        let event = transport_nostr_adapter::key_package_event_deletion_event(
            &account_id,
            &event_id_hex,
            self.wall_now_seconds(),
        );
        // Each relay gets a request of its own: the first acknowledgement ends
        // a request and cancels its other sends. They share one signature, so
        // a remote signer is asked once.
        let signer = signer.as_nostr_signer();
        let event =
            transport_nostr_adapter::sign_transport_event_for_publish(signer.clone(), &event)
                .await?;
        let requests = endpoints
            .into_iter()
            .map(|endpoint| NostrEventPublishRequest {
                endpoints: vec![endpoint],
                event: event.clone(),
                required_acks: 1,
            })
            .collect::<Vec<_>>();
        let outcomes = self
            .relay_client_for_account_id(&account_id_hex, signer)
            .publish_events_for_account(&account_id, &requests)
            .await;
        let mut accepted = 0;
        let mut first_error = None;
        for outcome in outcomes {
            match outcome {
                Ok(outcome) => accepted += outcome.accepted.len(),
                Err(error) => first_error = first_error.or(Some(error)),
            }
        }
        if accepted == 0 {
            return Err(first_error.map_or_else(
                || AppError::Publish("relay acknowledged zero key package deletions".to_owned()),
                AppError::from,
            ));
        }
        let path = self.key_package_record_path(label);
        if let Ok(record) = read_json::<KeyPackageRecord>(&path)
            && record.key_package_event_id == event_id_hex
        {
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(err.into()),
            }
        }
        Ok(accepted)
    }

    fn key_package_record_path(&self, label: &str) -> PathBuf {
        self.key_package_cache_dir()
            .join(KEY_PACKAGE_DIR)
            .join(format!("{label}.json"))
    }

    fn reusable_key_package_slot_id(
        &self,
        label: &str,
        account_id_hex: &str,
    ) -> Result<Option<String>, AppError> {
        let path = self.key_package_record_path(label);
        let record: KeyPackageRecord = match read_json(&path) {
            Ok(record) => record,
            Err(AppError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
                if self.key_package_cutover_replacement_pending(label) {
                    return Err(AppError::Publish(
                        "legacy key package replacement is pending but its stable slot is unavailable"
                            .into(),
                    ));
                }
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        if record.account_id_hex != account_id_hex || record.key_package_id.is_empty() {
            return Err(AppError::Publish(
                "legacy key package slot record does not match the local account".into(),
            ));
        }
        let bytes = hex::decode(&record.key_package_hex)?;
        // This helper only preserves the replaceable-event `d` slot. Classify
        // either deployed legacy bytes or current bytes so a strict-cutover
        // replacement can supersede the same slot; the publication boundary
        // below still rejects anything except a current KeyPackage.
        let key_package = KeyPackage::new(bytes);
        let metadata = [
            cgka_traits::group::ProtocolProfile::Current,
            cgka_traits::group::ProtocolProfile::Legacy,
        ]
        .into_iter()
        .find_map(|profile| {
            key_package_metadata(&key_package.clone().with_protocol_profile(profile)).ok()
        })
        .ok_or_else(|| AppError::Publish("legacy key package record is invalid".into()))?;
        if metadata.credential_identity_hex != account_id_hex {
            return Err(AppError::Publish(
                "legacy key package credential does not match the local account".into(),
            ));
        }
        Ok(Some(record.key_package_id))
    }

    fn validated_current_local_key_package(&self, label: &str) -> Option<KeyPackage> {
        let account = self.account_home().account(label).ok()?;
        let key_package = self.latest_key_package(label).ok()?;
        let metadata = key_package_metadata(&key_package).ok()?;
        (metadata.protocol_profile == cgka_traits::group::ProtocolProfile::Current
            && metadata.credential_identity_hex == account.account_id_hex)
            .then_some(key_package)
    }

    /// Persist strict-cutover replacement intent before the session layer can
    /// delete unpublished non-current private bundles during open.
    fn ensure_strict_cutover_replacement_intent_before_session_open(
        &self,
        label: &str,
    ) -> Result<(), AppError> {
        let setup_in_progress = self.account_home().account_setup_state(label)?.is_some();
        let storage = self.account_storage(label)?;
        let existing_lifecycle =
            storage.key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)?;
        if existing_lifecycle
            .as_ref()
            .is_some_and(|lifecycle| !lifecycle.stable_slot_id.is_empty())
        {
            return Ok(());
        }
        // A database this build line created empty holds no KeyPackage
        // published by an older device, whichever read opened it first
        // (mdk#3486). One whose earlier cutover already chose to fail closed
        // keeps that choice. A database without that record may be an
        // upgraded device's, so it is treated as one.
        let new_account_storage =
            storage.was_created_empty()? && !self.key_package_cutover_replacement_pending(label);
        let current_cache = self.validated_current_local_key_package(label).is_some();
        match self.reusable_key_package_slot_id(
            label,
            &self.account_home().account(label)?.account_id_hex,
        ) {
            Ok(Some(stable_slot_id)) => {
                let mut lifecycle = existing_lifecycle
                    .clone()
                    .unwrap_or_else(|| empty_key_package_lifecycle(String::new()));
                lifecycle.stable_slot_id = stable_slot_id;
                storage
                    .put_key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID, &lifecycle)?;
                if current_cache || self.mark_key_package_cutover_replacement_pending(label) {
                    return Ok(());
                }
            }
            Ok(None)
                if (new_account_storage || setup_in_progress)
                    && !storage.has_stored_key_package_bundles()? =>
            {
                // Only a newly-created or durably journaled account setup can
                // mint the first slot without migration evidence. Other
                // databases fail closed even when no private bundles remain:
                // they may have published under an unrecoverable `d`.
                let mut slot = [0u8; 32];
                OsRng.fill_bytes(&mut slot);
                storage.put_key_package_lifecycle(
                    cgka_traits::DEFAULT_CIPHERSUITE_ID,
                    &empty_key_package_lifecycle(hex::encode(slot)),
                )?;
                if self.mark_key_package_cutover_replacement_pending(label) {
                    return Ok(());
                }
            }
            Ok(None) | Err(_) if !new_account_storage && !setup_in_progress => {
                // A database that does not record its empty creation, outside
                // a journaled setup, is ambiguous: it may be an interrupted
                // fresh setup, or an upgraded device whose published stable
                // slot was lost. Do not
                // mint a second slot. Keep normal account reads available; the
                // setup publication boundary surfaces the typed recovery state.
                if self.mark_key_package_cutover_replacement_pending(label) {
                    return Ok(());
                }
            }
            Ok(None) | Err(_) => {
                // Preserve an explicit fail-closed marker. The publisher will
                // refuse to mint a second slot until migration can recover the
                // original `d` value.
                if self.mark_key_package_cutover_replacement_pending(label) {
                    return Ok(());
                }
            }
        }
        if self.key_package_cutover_replacement_pending(label) {
            return Ok(());
        }
        Err(AppError::Io(std::io::Error::other(
            "could not persist strict cutover replacement intent before session open",
        )))
    }

    fn legacy_incomplete_setup_requires_recovery(&self, label: &str) -> Result<bool, AppError> {
        if !self.account_storage_path(label).exists()
            || self.account_home().account_setup_state(label)?.is_some()
            || self.key_package_record_path(label).exists()
        {
            return Ok(false);
        }
        let storage = self.account_storage(label)?;
        // A database this build line created empty is a new account's, not a
        // legacy setup's, even when a read opened it before the first session
        // (mdk#3486).
        Ok(!storage.was_created_empty()?
            && storage
                .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)?
                .is_none()
            && !storage.has_stored_key_package_bundles()?)
    }

    #[cfg(test)]
    pub(crate) async fn member_key_package(
        &self,
        member_ref: &str,
    ) -> Result<KeyPackage, AppError> {
        // Local accounts: cache files are keyed by the account's canonical
        // label, so resolve the ref (which may be an npub or hex pubkey)
        // before looking up the cached key package. Using the raw ref here
        // would miss the file when inviting a local account by npub.
        let local_account = self.account_home().account(member_ref).ok();
        if let Some(account) = &local_account
            && let Some(key_package) = self.validated_current_local_key_package(&account.label)
        {
            return Ok(key_package);
        }
        let account_id = if let Some(account) = local_account {
            account.account_id_hex
        } else {
            PublicKey::parse(member_ref)
                .map_err(|_| AppError::InvalidPublicKey)?
                .to_hex()
        };
        if let Some(entry) = self
            .directory()
            .directory_entry_for_account_id(&account_id)?
        {
            if let Some(key_package) = entry.key_package {
                return Ok(validated_cached_key_package(&account_id, &key_package)?);
            }
            let source_relays = self.retain_safe_discovered_endpoints(
                transport_endpoints(&entry.relay_lists.nip65.relays),
                "member key package fetch",
            );
            if !source_relays.is_empty() {
                let records = self
                    .directory()
                    .fetch_key_package_events_for_account_id(&account_id, &source_relays)
                    .await?;
                let mut fetched = fresh_or_cached_key_package(
                    &account_id,
                    select_key_packages_from_records(
                        &account_id,
                        &records,
                        self.directory().directory_freshness_for_test(),
                        None,
                    )?,
                    Some(entry.clone()),
                )?;
                fetched.relay_lists = entry.relay_lists;
                self.directory().remember_directory_key_package(&fetched)?;
                return Ok(fetched.key_package);
            }
        }

        let fetched = self
            .directory()
            .fetch_latest_key_package_for_account_id(&account_id, Vec::new())
            .await?;
        Ok(fetched.key_package)
    }

    fn member_id(&self, member_ref: &str) -> Result<MemberId, AppError> {
        if let Ok(account) = self.account_home().account(member_ref) {
            return Ok(MemberId::new(hex::decode(account.account_id_hex)?));
        }
        let account_id = PublicKey::parse(member_ref)
            .map_err(|_| AppError::InvalidPublicKey)?
            .to_hex();
        Ok(MemberId::new(hex::decode(account_id)?))
    }

    fn profiles(&self) -> Result<Vec<AccountProfile>, AppError> {
        self.account_home()
            .accounts()?
            .into_iter()
            .map(|account| Ok(self.profile_for_account(account)))
            .collect()
    }

    fn profiles_by_id(&self) -> Result<HashMap<String, String>, AppError> {
        let account_ids = self
            .account_home()
            .accounts()?
            .into_iter()
            .map(|account| account.account_id_hex)
            .collect::<Vec<_>>();
        Ok(self
            .directory()
            .display_names_for_account_ids(&account_ids)?)
    }

    fn display_name_for_account_id(
        &self,
        account_id_hex: &str,
    ) -> Result<Option<String>, AppError> {
        let entry = self
            .directory()
            .directory_entry_for_account_id(account_id_hex)?;
        self.display_name_from_directory_entry(account_id_hex, entry.as_ref())
    }

    /// Resolve a display name from an ALREADY-FETCHED directory entry, falling
    /// back to a local account's label. Split out so callers that already hold
    /// the entry (e.g. notification building, #639) don't re-query
    /// `directory_entry_for_account_id`.
    /// Preserve its first-alias fallback; batched name reads historically use the last alias.
    pub(crate) fn display_name_from_directory_entry(
        &self,
        account_id_hex: &str,
        entry: Option<&UserDirectoryRecord>,
    ) -> Result<Option<String>, AppError> {
        if let Some(name) = display_name_for_profile(entry.and_then(|entry| entry.profile.as_ref()))
        {
            return Ok(Some(name));
        }
        Ok(self
            .account_home()
            .accounts()?
            .into_iter()
            .find(|account| account.account_id_hex == account_id_hex)
            .map(|account| account.label))
    }

    /// Kind-1210 rows are locally synthesized state projections, not authored
    /// Nostr events. Their sender is the authenticated MLS actor when one is
    /// available and is intentionally empty otherwise, so it is not a stable
    /// Nostr identity input. The chat-list preview renders the structured
    /// group-system payload and never consumes a sender display name.
    fn chat_list_sender_for_profile_hydration(message: &ChatListMessagePreview) -> Option<&str> {
        (message.kind != MARMOT_APP_EVENT_KIND_GROUP_SYSTEM).then_some(message.sender.as_str())
    }

    fn hydrate_chat_system_names(&self, rows: &mut [ChatListRow]) -> Result<(), AppError> {
        use chat_presentation::canonical_identity;
        let ids = rows
            .iter()
            .filter_map(|r| r.last_message.as_ref())
            .filter_map(|m| m.group_system.as_ref())
            .filter(|e| e.provenance == GroupSystemEventProvenance::AuthenticatedGroupState)
            .flat_map(|e| {
                [
                    e.actor_account_id_hex.as_deref(),
                    e.subject_account_id_hex.as_deref(),
                ]
            })
            .flatten()
            .filter_map(canonical_identity)
            .collect::<HashSet<_>>();
        if ids.is_empty() {
            return Ok(());
        }
        let caches = self.directory_caches()?;
        let shared = self.shared_storage()?;
        let local_accounts = self.directory().local_accounts_by_id()?;
        let mut names = HashMap::new();
        for id in ids {
            let profile = self
                .directory()
                .directory_entry_for_account_id_with_handles(
                    &id,
                    &caches,
                    &shared,
                    &local_accounts,
                )?
                .and_then(|entry| entry.profile);
            let name = conversation_presentation::identity_display_name(
                &id,
                profile.as_ref(),
                local_accounts
                    .get(&id)
                    .map(|account| account.label.as_str()),
            );
            names.insert(id, name);
        }
        for event in rows
            .iter_mut()
            .filter_map(|r| r.last_message.as_mut())
            .filter_map(|m| m.group_system.as_mut())
        {
            if event.provenance != GroupSystemEventProvenance::AuthenticatedGroupState {
                continue;
            }
            event.actor_display_name = event
                .actor_account_id_hex
                .as_deref()
                .and_then(canonical_identity)
                .and_then(|id| names.get(&id).cloned());
            event.subject_display_name = event
                .subject_account_id_hex
                .as_deref()
                .and_then(canonical_identity)
                .and_then(|id| names.get(&id).cloned());
        }
        Ok(())
    }

    fn hydrate_chat_list_rows(&self, rows: &mut [ChatListRow]) -> Result<(), AppError> {
        self.hydrate_chat_system_names(rows)?;
        let senders = rows
            .iter()
            .filter_map(|row| {
                row.last_message
                    .as_ref()
                    .and_then(Self::chat_list_sender_for_profile_hydration)
                    .map(ToOwned::to_owned)
            })
            .collect::<HashSet<_>>();
        let senders = senders.into_iter().collect::<Vec<_>>();
        let names = self.directory().display_names_for_account_ids(&senders)?;
        for row in rows {
            let Some(message) = row.last_message.as_mut() else {
                continue;
            };
            (message.attachment_kind, message.attachment_count) =
                media::classify_chat_list_attachments(message.media_json.as_deref());
            if let Some(name) = names.get(&message.sender) {
                message.sender_display_name = Some(name.clone());
            }
        }
        Ok(())
    }

    fn hydrate_chat_list_row(&self, row: Option<&mut ChatListRow>) {
        let Some(row) = row else {
            return;
        };
        if let Err(error) = self.hydrate_chat_system_names(std::slice::from_mut(row)) {
            tracing::warn!(target: "marmot_app::client", method = "hydrate_chat_list_row", error_kind = error.privacy_safe_kind(), "projecting system preview without display names");
        }
        let Some(message) = row.last_message.as_mut() else {
            return;
        };
        (message.attachment_kind, message.attachment_count) =
            media::classify_chat_list_attachments(message.media_json.as_deref());
        let Some(sender) = Self::chat_list_sender_for_profile_hydration(message) else {
            return;
        };
        // Optional names must not roll back the enclosing message projection.
        match self.display_name_for_account_id(sender) {
            Ok(Some(name)) => message.sender_display_name = Some(name),
            Ok(None) => {}
            Err(error) => {
                tracing::warn!(
                    target: "marmot_app::client",
                    method = "hydrate_chat_list_row",
                    error_kind = error.privacy_safe_kind(),
                    "projecting chat preview without display name",
                );
            }
        }
    }

    pub(crate) fn wall_now_seconds(&self) -> u64 {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(clock) = &self.inner.test_session_clock {
            return clock.wall_secs();
        }
        unix_now_seconds()
    }

    pub(crate) fn wall_now_ms(&self) -> i64 {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(clock) = &self.inner.test_session_clock {
            return i64::try_from(clock.wall_ms()).unwrap_or(i64::MAX);
        }
        notifications::unix_now_ms()
    }

    fn load_state(&self, label: &str) -> Result<AccountState, AppError> {
        self.ensure_account_state(label)?;
        let storage = self.account_storage(label)?.app_storage();
        // A retained route stored before switch times were kept is anchored
        // at the first load that finds it, persisted at once so the anchor
        // stays fixed across later loads. Sessions before the upgrade already
        // fetched its older traffic, and the comparison covers the rest of the
        // retained window. A failed stamp leaves the route backfilled in full
        // and is retried on the next load.
        if let Err(error) = storage.stamp_unrecorded_prior_route_switches(self.wall_now_seconds()) {
            tracing::warn!(
                target: "marmot_app",
                method = "load_state",
                error_kind = AppError::from(error).privacy_safe_kind(),
                "could not record switch times for retained routes"
            );
        }
        account_state_from_stored(storage.load_account_projection_state(label, MAX_SEEN_EVENT_IDS)?)
    }

    /// Persist the account snapshot. Concurrent runtimes (the main app and a
    /// short-lived notification-wake process) may save over the same account
    /// database; the durable transport cursor is merged clamp-then-max inside
    /// the save transaction (see `save_account_projection_state` in
    /// storage-sqlite for the full cross-process semantics), so a stale or
    /// cursor-less save can never lower or wipe an advanced cursor, and a
    /// stored value poisoned above `now + TRANSPORT_CURSOR_MAX_FUTURE_SKEW` is
    /// healed down on the next save that learned a cursor. Known residual: a
    /// skew-inflated but within-clamp cursor persists until wall clock passes
    /// it — bounded exposure, ~180s beyond the 120s
    /// `APP_RUNTIME_RELAY_REBUILD_LOOKBACK`. A deliberate cursor reset must be
    /// a dedicated named API; a raw save cannot lower the merged value.
    #[cfg(test)]
    fn save_state(&self, state: &AccountState) -> Result<(), AppError> {
        self.account_storage(&state.label)?
            .app_storage()
            .save_account_projection_state(
                &stored_state_from_account_state(state),
                MAX_SEEN_EVENT_IDS,
                TRANSPORT_CURSOR_MAX_FUTURE_SKEW.as_secs(),
            )?;
        self.inner
            .chat_list_projection_stale
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .invalidate(&state.label);
        Ok(())
    }

    /// Rebuild `label`'s chat list on its next read and wake presentation,
    /// without writing anything.
    pub(crate) fn invalidate_chat_list_projection(&self, label: &str) {
        self.inner
            .chat_list_projection_stale
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .invalidate(label);
        self.inner.presentation_signals.wake_account(label);
    }

    fn save_state_delta_clearing_local_group_deletion_frontiers_and_acking_application_events(
        &self,
        delta: &AccountState,
        frontiers_to_clear: &[(String, u64)],
        application_event_ids_to_ack: &[MessageId],
        local_account_id_hex: Option<&str>,
    ) -> Result<(), AppError> {
        let storage = self.account_storage(&delta.label)?;
        let owned_account_id_hex;
        let account_id_hex = if delta.groups.is_empty() {
            ""
        } else {
            match local_account_id_hex {
                Some(id) => id,
                None => {
                    owned_account_id_hex =
                        self.account_home().account(&delta.label)?.account_id_hex;
                    owned_account_id_hex.as_str()
                }
            }
        };
        let classifier = Self::chat_list_mention_classifier(account_id_hex);
        storage
            .app_storage()
            .save_account_projection_delta_and_refresh_dirty_chat_list_rows(
                &stored_state_from_account_state(delta),
                MAX_SEEN_EVENT_IDS,
                TRANSPORT_CURSOR_MAX_FUTURE_SKEW.as_secs(),
                frontiers_to_clear,
                application_event_ids_to_ack,
                account_id_hex,
                &classifier,
            )?;
        if !delta.groups.is_empty() {
            self.inner.presentation_signals.wake_account(&delta.label);
        }
        Ok(())
    }

    fn save_state_delta_and_refresh_created_chat_list_row(
        &self,
        delta: &AccountState,
        frontiers_to_clear: &[(String, u64)],
        application_event_ids_to_ack: &[MessageId],
        local_account_id_hex: &str,
        group_id_hex: &str,
    ) -> Result<ChatListRow, AppError> {
        let classifier = Self::chat_list_mention_classifier(local_account_id_hex);
        let has_other_dirty_groups = delta
            .groups
            .iter()
            .any(|group| group.group_id_hex != group_id_hex);
        let mut row = self
            .account_storage(&delta.label)?
            .app_storage()
            .save_account_projection_delta_and_refresh_chat_list_row(
                &stored_state_from_account_state(delta),
                MAX_SEEN_EVENT_IDS,
                TRANSPORT_CURSOR_MAX_FUTURE_SKEW.as_secs(),
                frontiers_to_clear,
                application_event_ids_to_ack,
                local_account_id_hex,
                group_id_hex,
                &classifier,
            )?
            .ok_or_else(|| AppError::UnknownGroup(group_id_hex.to_owned()))?;
        self.inner.presentation_signals.wake_account(&delta.label);
        self.hydrate_chat_list_row(Some(&mut row));

        // Only the created row belongs on the response tail. Preserve any
        // pre-existing stale marker, and add one if this delta also persisted
        // another dirty group; a later full-list query performs that rebuild.
        // A single-row refresh does not prove the full projection is warmed.
        if has_other_dirty_groups {
            self.inner
                .chat_list_projection_stale
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .invalidate(&delta.label);
        }
        Ok(row)
    }

    pub(crate) fn delete_group_local_data(
        &self,
        label: &str,
        group_id_hex: &str,
    ) -> Result<bool, AppError> {
        self.ensure_account_state(label)?;
        let storage = self.account_storage(label)?;
        let group_id = GroupId::new(hex::decode(group_id_hex)?);
        let normalized_group_id_hex = hex::encode(group_id.as_slice());
        if storage
            .disbanding_group_ids_hex()?
            .contains(&normalized_group_id_hex)
        {
            return Err(AppError::GroupDisbanding(group_id_hex.to_owned()));
        }
        let policy = self.timeline_read_policy(label);
        let deleted = policy.commit_timeline_change(|| {
            let stitched = storage
                .app_storage()
                .reinit_lineage_chain_hex(&normalized_group_id_hex)?
                .len()
                > 1;
            let result = storage.delete_local_group_data(group_id_hex);
            if stitched && !matches!(&result, Ok(outcome) if !outcome.did_delete()) {
                policy
                    .revision
                    .send_modify(|revision| revision.lineage = revision.lineage.wrapping_add(1));
            }
            Ok::<_, AppError>(result?.did_delete())
        })?;
        self.inner.presentation_signals.wake_account(label);
        self.inner
            .chat_list_projection_stale
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .invalidate(label);
        self.inner
            .chat_list_projection_warmed
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(label);
        Ok(deleted)
    }

    fn account_and_storage(
        &self,
        account_ref: &str,
    ) -> Result<(AccountSummary, storage_sqlite::SqliteAppStorage), AppError> {
        let account = self.ready_account(account_ref)?;
        let storage = self.account_storage(&account.label)?.app_storage();
        Ok((account, storage))
    }

    fn app_storage_for(
        &self,
        account_ref: &str,
    ) -> Result<storage_sqlite::SqliteAppStorage, AppError> {
        let (_, storage) = self.account_and_storage(account_ref)?;
        Ok(storage)
    }

    fn app_storage_by_label(
        &self,
        label: &str,
    ) -> Result<storage_sqlite::SqliteAppStorage, AppError> {
        self.ensure_account_state(label)?;
        Ok(self.account_storage(label)?.app_storage())
    }

    fn chat_list_storage(
        &self,
        account_ref: &str,
    ) -> Result<storage_sqlite::SqliteAppStorage, AppError> {
        let account = self.ready_account(account_ref)?;
        self.ensure_chat_list_projection(&account)?;
        Ok(self.account_storage(&account.label)?.app_storage())
    }

    fn ensure_account_state(&self, label: &str) -> Result<(), AppError> {
        self.ready_account(label).map(drop)
    }

    /// The account's record, once its state is prepared in this process.
    /// Almost every storage access comes through here, so it reads the record
    /// file only once.
    fn ready_account(&self, account_ref: &str) -> Result<AccountSummary, AppError> {
        let _span = tracing::debug_span!(
            target: "marmot_app::storage",
            "ready_account",
            method = "ready_account"
        )
        .entered();
        let account = self.account_home().account(account_ref)?;
        let label = account.label.as_str();
        let mut ready = self
            .inner
            .account_state_ready
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if ready.contains(label) {
            return Ok(account);
        }
        #[cfg(test)]
        self.inner
            .local_open_gates
            .wait(label, AccountStartupStage::AccountState);
        // Run KeyPackage cutover before this open's other account-storage
        // work. It tells a fresh local account from an upgraded device whose
        // missing JSON slot must fail closed by whether the database records
        // that it was created empty, so earlier reads do not change its answer.
        self.ensure_strict_cutover_replacement_intent_before_session_open(label)?;
        self.account_storage(label)?
            .app_storage()
            .ensure_account_projection_with_identity(label, &account.account_id_hex)?;
        ready.insert(label.to_owned());
        Ok(account)
    }

    /// Build the unread-mention classifier injected into the chat-list
    /// projection. The storage layer never parses nostr/NIP-21, so it calls back
    /// into the same notification mention classification (`p`-tag + inline nostr
    /// pubkey references, i.e. bare `@npub1…` handles and explicit `nostr:`
    /// URIs) used for push notifications, scoped to the local account. The
    /// unread window is already kind-9 filtered, but the real chat kind is
    /// passed for correctness.
    pub(crate) fn chat_list_mention_classifier(
        account_id_hex: &str,
    ) -> impl Fn(&str, &[Vec<String>]) -> bool + use<> {
        let account_id_hex = account_id_hex.to_owned();
        move |plaintext, tags| {
            crate::notifications::message_text_mentions_account(
                MARMOT_APP_EVENT_KIND_CHAT,
                plaintext,
                tags,
                &account_id_hex,
            )
        }
    }

    fn ensure_chat_list_projection(&self, account: &AccountSummary) -> Result<(), AppError> {
        self.prepare_chat_list_projection(account, None)
    }

    fn prepare_chat_list_projection(
        &self,
        account: &AccountSummary,
        pinned: Option<&SqliteAccountStorage>,
    ) -> Result<(), AppError> {
        // The generation this rebuild covers. An invalidation while it runs
        // moves the generation past it, so the list stays stale for the
        // next read instead of the rebuild clearing a mark it never saw.
        let (stale, generation) = {
            let staleness = self
                .inner
                .chat_list_projection_stale
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            (
                staleness.is_stale(&account.label),
                staleness.generation(&account.label),
            )
        };
        let warmed = self
            .inner
            .chat_list_projection_warmed
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .contains(&account.label);
        if warmed && !stale {
            return Ok(());
        }
        let storage = match pinned {
            Some(store) => store.app_storage(),
            None => self.account_storage(&account.label)?.app_storage(),
        };
        let classifier = Self::chat_list_mention_classifier(&account.account_id_hex);
        if stale {
            storage.refresh_chat_list_rows(&account.account_id_hex, &classifier)?;
        } else {
            storage.ensure_chat_list_rows(&account.account_id_hex, &classifier)?;
        }
        #[cfg(test)]
        CHAT_LIST_REFRESH_HOOK.with(|hook| {
            if let Some(hook) = hook.borrow_mut().take() {
                hook();
            }
        });
        // An evicted folder store cannot mark its replacement's projection warm.
        let _stores = if let Some(store) = pinned {
            let stores = self
                .inner
                .account_storages
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if !stores
                .get(&account.label)
                .is_some_and(|cached| cached.shares_connection_with(store))
            {
                return Ok(());
            }
            Some(stores)
        } else {
            None
        };
        self.inner
            .chat_list_projection_warmed
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(account.label.clone());
        self.inner
            .chat_list_projection_stale
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .record_rebuilt(&account.label, generation);
        Ok(())
    }

    fn profile_for_account(&self, account: AccountSummary) -> AccountProfile {
        let relay_lists = self
            .directory()
            .account_relay_list_status_for_account_id(&account.account_id_hex)
            .unwrap_or_else(|_| AccountRelayListStatus::empty());
        AccountProfile {
            inbox_endpoints: self
                .account_inbox_endpoints(&account.label, &relay_lists)
                .into_iter()
                .map(|endpoint| endpoint.0)
                .collect(),
            account_id_hex: account.account_id_hex,
        }
    }

    fn account_inbox_endpoints(
        &self,
        _label: &str,
        relay_lists: &AccountRelayListStatus,
    ) -> Vec<TransportEndpoint> {
        let offered = relay_lists.inbox.relays.len();
        let safe = self.retain_safe_discovered_endpoints(
            transport_endpoints(&relay_lists.inbox.relays),
            "local account inbox activation",
        );
        if !safe.is_empty() {
            return safe;
        }
        let fallback = self.relay_endpoints();
        if offered > 0 {
            tracing::warn!(
                target: "marmot_app::relay_plane",
                method = "account_inbox_endpoints",
                offered = offered,
                fallback = fallback.len(),
                "published account inbox has no usable endpoints; using configured defaults"
            );
        }
        fallback
    }

    fn key_package_endpoints(
        &self,
        label: &str,
        relay_lists: &AccountRelayListStatus,
    ) -> Result<Vec<TransportEndpoint>, AppError> {
        // KeyPackages publish to (and are fetched from) the account's NIP-65
        // (kind 10002) outbox relays; there is no dedicated KeyPackage relay
        // list. Fall back to the configured default relays when the account has
        // no usable NIP-65 relay. This runtime fallback is not published as a
        // replacement for the account's relay list.
        let refreshed_nip65;
        let mut nip65 = &relay_lists.nip65;
        let generated_outbox = if nip65.relays.is_empty() {
            // An open generated setup has not projected the NIP-65 list its
            // bootstrap publishes yet. Route to the relays that list declares,
            // not to the app's (mdk#2359).
            let generated = self.generated_setup_outbox_relays(label)?;
            if generated.is_none() {
                // Setup removes its journal and context only after projecting
                // its lists, so one that completed since `relay_lists` was
                // read shows them in a fresh read.
                refreshed_nip65 = self.account_relay_list_status(label)?.nip65;
                if !refreshed_nip65.relays.is_empty() || !refreshed_nip65.read_relays.is_empty() {
                    nip65 = &refreshed_nip65;
                }
            }
            generated
        } else {
            None
        };
        let outbox = generated_outbox.unwrap_or_else(|| transport_endpoints(&nip65.relays));
        let offered = outbox.len();
        let canonicalize = |endpoints: Vec<TransportEndpoint>| -> Vec<TransportEndpoint> {
            let mut canonical = Vec::with_capacity(endpoints.len());
            for endpoint in endpoints {
                let endpoint =
                    TransportEndpoint(transport_nostr::canonical_relay(endpoint.as_str()));
                if !canonical.contains(&endpoint) {
                    canonical.push(endpoint);
                }
            }
            canonical
        };
        let safe = canonicalize(
            self.retain_safe_discovered_endpoints(outbox, "local account key package routing"),
        );
        if !safe.is_empty() {
            return Ok(safe);
        }
        // Respect NIP-65 read-only declarations even when declared write relays
        // are empty or unsafe and routing falls back to configured defaults.
        use nostr::prelude::RelayUrl;
        let writes: BTreeSet<_> = nip65
            .relays
            .iter()
            .filter_map(|endpoint| RelayUrl::parse(endpoint).ok())
            .collect();
        let read_only: BTreeSet<_> = nip65
            .read_relays
            .iter()
            .filter_map(|endpoint| RelayUrl::parse(endpoint).ok())
            .filter(|relay| !writes.contains(relay))
            .collect();
        let default_endpoints = self.relay_endpoints();
        let default_count = default_endpoints.len();
        let fallback = canonicalize(
            default_endpoints
                .into_iter()
                .filter(|endpoint| {
                    RelayUrl::parse(endpoint.as_str())
                        .is_ok_and(|relay| !read_only.contains(&relay))
                })
                .collect(),
        );
        if offered > 0 || fallback.len() < default_count {
            tracing::warn!(
                target: "marmot_app::relay_plane",
                method = "key_package_endpoints",
                offered = offered,
                fallback_before_read_only = default_count,
                fallback = fallback.len(),
                "published account outbox has no usable endpoints; using filtered configured defaults"
            );
        }
        Ok(fallback)
    }

    /// The NIP-65 relays an open generated setup declares. `None` once setup
    /// completes, or when its context is missing or unreadable.
    fn generated_setup_outbox_relays(
        &self,
        label: &str,
    ) -> Result<Option<Vec<TransportEndpoint>>, AppError> {
        let home = self.account_home();
        if !home
            .account_setup_state(label)?
            .is_some_and(|state| state.kind == AccountSetupKind::GeneratedIdentity)
        {
            return Ok(None);
        }
        Ok(home
            .account_setup_context(label)?
            .and_then(|bytes| {
                serde_json::from_slice::<runtime::GeneratedAccountSetupContext>(&bytes).ok()
            })
            .map(|context| context.outbox_relays()))
    }

    fn transport_label(&self) -> &'static str {
        "relay"
    }

    fn account_dir(&self, label: &str) -> PathBuf {
        self.account_home().account_dir(label)
    }

    fn account_storage_path(&self, label: &str) -> PathBuf {
        self.account_dir(label).join(SESSION_DB_FILE)
    }

    /// Close every SQLite database this app has open and release the root
    /// runtime lease, so nothing this process owns holds a file lock inside the
    /// Marmot root.
    ///
    /// This closes databases out from under any work still running, including
    /// a running account engine (see [`SqliteAccountStorage::close`] for what
    /// that does to in-flight transactions).
    /// [`MarmotAppRuntime::shutdown_and_close`] is the sequenced entry point
    /// host apps should use; it stops admission and settles NIP-46 adoption
    /// before calling this, then drains workers afterwards.
    ///
    /// **Terminal.** [`Self::storage_is_closed`] latches, and every database
    /// accessor then fails with
    /// [`StorageError::Closed`][cgka_traits::storage::StorageError::Closed]
    /// rather than reopening;
    /// otherwise a stray background read would re-lock the container a host has
    /// just been told is lock-free. Construct a new [`MarmotApp`] to use the
    /// root again. Idempotent.
    ///
    /// This exists for hosts that share the Marmot root across processes
    /// through a container the OS polices. On iOS the root lives in an App
    /// Group container shared with the Notification Service Extension, and a
    /// process suspended while holding *any* lock there is killed with
    /// `0xdead10cc` — which a WAL connection does for its whole lifetime, and
    /// the root lease does by design. Dropping handles cannot fix that: a
    /// connection sits behind `Arc`s shared with the OpenMLS adapter and
    /// projections, so the host can neither observe nor await the last clone
    /// going away. And the app's caches do not hold every connection: each
    /// account engine opens its own connection to `session.sqlite`. So every
    /// lock-holding resource registers a closer when it opens, and this closes
    /// all of them.
    ///
    /// Every database is attempted even if an earlier one fails; the first
    /// error is returned once all of them have been closed.
    pub fn close_storage(&self) -> Result<(), AppError> {
        let started_at = Instant::now();
        // Exclusive for the whole teardown. The `storage_closed` flag alone
        // would not make this atomic: two concurrent closes could interleave so
        // that one released the root lease and returned while the other was
        // still closing connections, and an open already in flight could finish
        // creating its connection after this method returned. Either way the
        // host would be told the container is lock-free while a lock still
        // existed. Holding the writer means every opener has either published
        // (so the drain below closes it) or has not yet checked the flag (so it
        // will refuse).
        #[cfg(test)]
        if matches!(
            self.inner.storage_lifecycle.try_write(),
            Err(std::sync::TryLockError::WouldBlock)
        ) {
            self.inner
                .contended_storage_closes
                .fetch_add(1, Ordering::Release);
        }
        let _lifecycle = self
            .inner
            .storage_lifecycle
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.inner.storage_closed.store(true, Ordering::Release);
        self.inner
            .nip46_adoptions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .closed = true;
        let _ = self.abort_all_public_indexer_copies();
        self.stop_emoji_set_installs();
        self.inner.presentation_signals.catalog_changed();

        // Empty the lookup caches so nothing reaches a closed handle through
        // them, but keep their handles alive until the closers below have
        // closed them explicitly rather than by a last drop.
        let account_storages = self
            .inner
            .account_storages
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .drain()
            .map(|(label, storage)| {
                let _ = self.inner.presentation_signals.account_resets.send(label);
                storage
            })
            .collect::<Vec<_>>();
        // Latch every database closed first: a media sweep waiting on a
        // compacting account's connection holds its store's sweep lock, which
        // the media close below takes. The VACUUM polls the latch, stops and
        // rolls back, and the sweep then fails as closed.
        self.inner.root_closers.begin_close_all();
        // Registered handles (media stores) close with the databases. Media
        // files hold no locks; closing stops media I/O at the same instant.
        let registered_closed = self.inner.close_registry.close_all();
        self.inner
            .account_media_stores
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
        self.inner
            .legacy_media_migrations
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
        let directory_caches = self
            .inner
            .directory_caches
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .drain()
            .map(|(_, cache)| cache)
            .collect::<Vec<_>>();
        let shared_storage = self
            .inner
            .shared_storage
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();

        // Every lock-holding resource in the root registered a closer when it
        // opened, including each account engine's own `session.sqlite`
        // connection, which no cache holds (mdk#2323).
        let (closed, first_error) = self.inner.root_closers.close_all();
        let closed = closed + registered_closed;
        drop((account_storages, directory_caches, shared_storage));

        // Last: the lease guards the databases, so it outlives them.
        drop(
            self.inner
                .root_runtime_lease
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take(),
        );
        self.inner
            .storage_close_completed
            .store(true, Ordering::Release);

        tracing::debug!(
            target: "marmot_app::storage",
            method = "close_storage",
            databases_closed = closed,
            elapsed_ms = started_at.elapsed().as_millis() as u64,
            failed = first_error.is_some(),
            "app storage closed",
        );
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// Save a network policy on this app's root while the app is open.
    ///
    /// The save holds this app's storage admission for its whole duration,
    /// including any keyring I/O, so [`Self::close_storage`] waits for it and
    /// a host told that storage is closed knows no save still holds the root.
    /// After the close starts, this refuses. The policy applies as
    /// [`set_network_policy`] describes: an app already routes by one policy,
    /// so a different one is saved for the next launch.
    pub fn set_network_policy(
        &self,
        policy: &NetworkPolicy,
    ) -> Result<NetworkPolicySave, AppError> {
        // Open the shared store before taking admission: opening it takes
        // admission itself, and a close queued between two read acquisitions
        // would deadlock with this save.
        let OpenSharedStorage { root, storage } = self.shared_storage_with_root()?;
        let _admission = self.begin_storage_open("network policy")?;
        network_policy::set_network_policy_on_open_root(
            &root,
            &storage,
            &self.inner.config.deployment.keychain_service,
            policy,
        )
    }

    /// Read this app's saved network policy while the app is open, as
    /// [`load_network_policy`] does for a root with no client. The SQLite read
    /// holds this app's storage admission, so [`Self::close_storage`] waits
    /// for it; the keyring read that opens a sealed credential happens after,
    /// holding nothing of the root.
    pub fn load_network_policy(&self) -> Result<Option<NetworkPolicy>, AppError> {
        let storage = self.shared_storage()?;
        let snapshot = {
            let _admission = self.begin_storage_open("network policy")?;
            network_policy::snapshot_on_open_root(&storage)?
        };
        Ok(network_policy::open_snapshot(snapshot)?.map(|(policy, _)| policy))
    }

    /// Whether [`Self::close_storage`] has finished closing every database and
    /// releasing the root lease. Databases are unreachable from this handle
    /// once it returns true.
    #[must_use]
    pub fn storage_is_closed(&self) -> bool {
        self.inner.storage_close_completed.load(Ordering::Acquire)
    }

    /// Fail rather than reopen a database after [`Self::close_storage`].
    fn ensure_storage_open(&self, database: &'static str) -> Result<(), AppError> {
        if self.inner.storage_closed.load(Ordering::Acquire) {
            return Err(AppError::from(cgka_traits::StorageError::Closed(format!(
                "{database} unavailable: app storage is closed"
            ))));
        }
        Ok(())
    }

    /// Admission for a database *open*, held from the closed check through
    /// publication into the handle cache.
    ///
    /// Opens are readers, so they still run concurrently with each other;
    /// [`Self::close_storage`] is the writer. That is what makes the close's
    /// promise true: an open holding this guard either publishes before the
    /// close can start draining, or has not yet checked the flag and will
    /// refuse. No connection can be created after the close returns.
    ///
    /// Cache *hits* deliberately skip this — a handle already in the cache is
    /// one the close will drain and shut, so returning a clone of it cannot
    /// leak a lock, and the hot read path stays uncontended.
    fn begin_storage_open(
        &self,
        database: &'static str,
    ) -> Result<RwLockReadGuard<'_, ()>, AppError> {
        let guard = self
            .inner
            .storage_lifecycle
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.ensure_storage_open(database)?;
        Ok(guard)
    }

    /// Local audit cursor work is admitted under the root owner's storage
    /// lifecycle. The closure must finish before any HTTP await.
    pub(crate) fn with_audit_export_admission<T>(
        &self,
        attempt: &audit_export_lifecycle::AuditExportAttempt,
        work: impl FnOnce() -> Result<T, AppError>,
    ) -> Result<Option<T>, AppError> {
        let _storage = self.begin_storage_open("audit export")?;
        if self
            .inner
            .root_runtime_lease
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_none()
        {
            return Err(AppError::AuditLogUpload(
                "audit export requires exclusive root ownership".into(),
            ));
        }
        self.inner
            .audit_export_lifecycle
            .admit(attempt, work)
            .transpose()
    }

    /// This process's record of the account's legacy attachment migration
    /// (mdk#2314 step 6), shared by the worker's batches and usage reads.
    pub(crate) fn legacy_media_migration(
        &self,
        label: &str,
    ) -> media::legacy_migration::SharedLegacyMigration {
        self.inner
            .legacy_media_migrations
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entry(label.to_owned())
            .or_default()
            .clone()
    }

    /// The account's encrypted media store over `storage`, the caller's
    /// handle on that account's database, in `<account>/media`. It never
    /// opens a database itself, and `storage` must be the account's current
    /// cached handle: an evicted one is refused.
    /// Creation is admitted like a database open: under the storage
    /// lifecycle guard, so a store either exists before `close_storage`
    /// closes them all or is refused afterwards. Blocking callers only.
    pub(crate) fn account_media_store(
        &self,
        label: &str,
        storage: &SqliteAccountStorage,
    ) -> Result<AccountMediaStore, AppError> {
        let _lifecycle = self.begin_storage_open("media store")?;
        let mut stores = self
            .inner
            .account_media_stores
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Only the account's current handle may own its store. Removal drops
        // the cached handle before it evicts the store under this lock, so a
        // caller still holding an evicted handle can neither recreate a store
        // after removal nor replace (and close) a reopened account's store.
        let current = self
            .inner
            .account_storages
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(label)
            .is_some_and(|cached| cached.shares_connection_with(storage));
        if !current {
            return Err(AppError::from(cgka_traits::StorageError::Closed(
                "media store unavailable: account storage handle was evicted".into(),
            )));
        }
        if let Some(store) = stores.get(label).filter(|store| {
            !store.is_closed()
                && store
                    .catalog()
                    .storage()
                    .shares_connection_with(&storage.app_storage())
        }) {
            return Ok(store.clone());
        }
        let store = media_store::MediaStore::new(
            self.account_dir(label).join(media_store::MEDIA_DIRECTORY),
            storage_sqlite::SqliteMediaCatalog::new(storage.app_storage()),
        );
        // Replacing a store for an older handle closes that one first.
        let closing = store.clone();
        self.inner
            .close_registry
            .register(media_close_key(label), move || closing.close());
        stores.insert(label.to_owned(), store.clone());
        Ok(store)
    }

    /// The account's storage if it is already open, and only while app
    /// storage is: it never opens a database, so a drop path cannot reopen one
    /// that `shutdown_and_close` or a removal let go of.
    pub(crate) fn open_account_storage(&self, label: &str) -> Option<SqliteAccountStorage> {
        self.ensure_storage_open("account storage").ok()?;
        self.inner
            .account_storages
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(label)
            .cloned()
    }

    /// Observe account-open admission before analytics or cache locks; preserve the original storage result.
    fn account_storage(&self, label: &str) -> Result<SqliteAccountStorage, AppError> {
        let probe = self
            .inner
            .startup_diagnostics
            .observe_pending_open(NativeStartupStage::ProductAnalyticsAdmission);
        let result = self.account_storage_observed(label, &probe);
        probe.finish(result.is_ok());
        result
    }

    /// The progress clock every open of `label`'s database advances, whoever
    /// opens it, so a starting worker sees migrations it waits behind
    /// (mdk#3145).
    pub(crate) fn account_open_progress(&self, label: &str) -> Arc<AccountOpenProgress> {
        self.inner
            .account_open_progress
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entry(label.to_owned())
            .or_default()
            .clone()
    }

    /// Reuse the caller's scope across analytics admission and native open work; the caller owns retirement.
    fn account_storage_observed(
        &self,
        label: &str,
        probe: &startup_diagnostics::NativeStartupProbe,
    ) -> Result<SqliteAccountStorage, AppError> {
        probe.phase(NativeStartupStage::ProductAnalyticsAdmission);
        let permit = self.inner.product_analytics.permit();
        probe.phase(NativeStartupStage::AccountStorageCache);
        let result = self.account_storage_unobserved(label, probe);
        if let Err(error) = &result {
            self.inner
                .product_analytics
                .storage_failure(permit.as_ref(), error);
        }
        result
    }

    /// Reuse a cached store or perform the guarded key/open path, reporting only fixed phases to the probe.
    fn account_storage_unobserved(
        &self,
        label: &str,
        probe: &startup_diagnostics::NativeStartupProbe,
    ) -> Result<SqliteAccountStorage, AppError> {
        self.ensure_storage_open("account storage")?;
        if let Some(storage) = self
            .inner
            .account_storages
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(label)
            .cloned()
        {
            return Ok(storage);
        }
        probe.record_history();
        probe.phase(NativeStartupStage::StorageAdmission);
        let lifecycle = self.begin_storage_open("account storage")?;
        let _span = tracing::debug_span!(
            target: "marmot_app::storage",
            "account_storage_open",
            method = "account_storage"
        )
        .entered();
        let path = self.account_storage_path(label);
        let lock = sqlcipher::database_open_lock(&path);
        probe.phase(NativeStartupStage::DatabaseOpenLock);
        let database = lock.lock();
        // Another opener may have filled the cache while we waited. Hold the
        // database guard through key selection, migrations and publication.
        if let Some(storage) = self
            .inner
            .account_storages
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(label)
            .cloned()
        {
            return Ok(storage);
        }
        probe.phase(NativeStartupStage::AccountResolution);
        let account = self.account_home().account(label)?;
        let key = if account.local_signing {
            probe.phase(NativeStartupStage::SigningKeys);
            let keys = self.account_home().load_signing_keys(label)?;
            probe.phase(NativeStartupStage::KeyDerivation);
            self.sqlcipher_key_locked(label, &keys, &database, SqlcipherDatabaseKind::Session)?
        } else {
            probe.phase(NativeStartupStage::ExternalDatabaseSecret);
            self.external_sqlcipher_key(
                label,
                &account.account_id_hex,
                &database,
                SqlcipherDatabaseKind::Session,
            )?
        };
        let migration_observation = self.inner.product_analytics.operation(
            ProductFamily::Storage,
            "migration",
            ProductUnit::Attempt,
        );
        probe.phase(NativeStartupStage::EncryptedStoreOpen);
        let account_open = self.account_open_progress(label);
        let observer = |progress| {
            use storage_sqlite::{StorageOpenPhase as Phase, StorageOpenProgress as Progress};
            let (version, success, completed) = match progress {
                Progress::Phase(phase) => {
                    probe.phase(match phase {
                        Phase::CipherConfiguration => NativeStartupStage::CipherConfiguration,
                        Phase::CipherKeyApplication => NativeStartupStage::CipherKeyApplication,
                        Phase::OperationalPragmas => NativeStartupStage::OperationalPragmas,
                        Phase::MigrationInspection => NativeStartupStage::MigrationInspection,
                    });
                    return;
                }
                Progress::MigrationStarted(version) => {
                    probe.progress(NativeStartupStage::MigrationApply, Some(version), 0);
                    return;
                }
                Progress::MigrationFinished { version, success } => {
                    (version, success, u32::from(success))
                }
                Progress::MigrationBatchFinished {
                    version,
                    success,
                    migrations_completed,
                } => (version, success, migrations_completed),
                _ => return,
            };
            if completed > 0 {
                account_open.migration_applied();
            }
            probe.progress(
                if success {
                    NativeStartupStage::MigrationInspection
                } else {
                    NativeStartupStage::MigrationApply
                },
                Some(version),
                completed,
            );
        };
        let opened = SqliteAccountStorage::open_encrypted_observed(&path, &key, &observer);
        if let Some(observation) = migration_observation {
            match &opened {
                Ok(storage) if storage.migration_summary().0 > 0 => {
                    let (applied, duration) = storage.migration_summary();
                    observation.count("success", ProductUnit::Transition, applied as u64);
                    observation.finish_with_duration("success", duration);
                }
                Err(cgka_traits::StorageError::UnsupportedSchemaVersion { .. }) => {
                    observation.finish("unsupported")
                }
                _ => observation.discard(),
            }
        }
        let storage = opened?;
        // Still under the database guard and before publication, so no reader
        // sees a cache whose version changed.
        let classifier = Self::chat_list_mention_classifier(&account.account_id_hex);
        storage
            .app_storage()
            .install_caches(&storage_sqlite::CacheRebuildContext {
                local_account_id_hex: &account.account_id_hex,
                mention_classifier: &classifier,
            })?;
        // Registering under `lifecycle` is what keeps this connection
        // reachable by a later `close_storage`; see `begin_storage_open`.
        self.inner
            .root_closers
            .register(&lifecycle, storage.closer());
        let mut storages = self
            .inner
            .account_storages
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Ok(storages
            .entry(label.to_owned())
            .or_insert_with(|| storage.clone())
            .clone())
    }

    pub(crate) fn record_account_app_event(
        &self,
        label: &str,
        message: &AppMessageProjection,
    ) -> Result<AppProjectionUpdate, AppError> {
        self.record_account_app_event_at(label, message, self.wall_now_seconds())
    }

    /// Commit source projection atomically; optional outgoing retention runs
    /// after the outermost commit and cannot reject accepted publication.
    pub(crate) fn record_account_app_event_at(
        &self,
        label: &str,
        message: &AppMessageProjection,
        received_at: u64,
    ) -> Result<AppProjectionUpdate, AppError> {
        // Keep source/retention and chat-list refresh atomic: a refresh failure
        // must leave the accepted fanout able to reconstruct its completion.
        let storage = self.account_storage(label)?;
        let update = cgka_traits::StorageProvider::with_transaction(&storage, |storage| {
            let storage_update = storage.app_storage().record_app_event_with_source(
                &stored_app_event_from_projection(message, received_at),
                message.retention,
                message.authority,
            )?;
            if message.direction == "sent" {
                storage
                    .app_storage()
                    .retain_attachment_uploads_after_commit(
                        &message.group_id_hex,
                        &message.message_id_hex,
                        received_at,
                        runtime::attachment_controls::default_policy(&self.inner.config)
                            .retained_bytes,
                    );
            }
            self.app_projection_update(label, storage_update)
        })?;
        if message.direction == "sent" {
            // The worker promotes the message's staged uploads.
            self.inner.presentation_signals.wake_account(label);
        }
        Ok(update)
    }

    /// Import a sibling's history for one chat (mdk#2628 4.2a), with the
    /// chat-list refresh in the same transaction. `None` when every event was
    /// already held or skipped.
    ///
    /// First links each predecessor of `links` into its successor's
    /// conversation as a hidden group, newest link first so each successor
    /// exists before its predecessor links to it, and the rows land in the
    /// conversation they belong to (mdk#3976); a link that conflicts with one
    /// already held refuses the whole import. Returns whether any link was
    /// new.
    pub(crate) fn import_account_app_events(
        &self,
        label: &str,
        group_id_hex: &str,
        source: &storage_sqlite::HistoryImportProvenance,
        events: &[storage_sqlite::ImportedAppEvent],
        links: &[history_bundle::ReInitLink],
    ) -> Result<(usize, Option<AppProjectionUpdate>, bool), AppError> {
        let account = self.account_home().account(label)?;
        let mention_classifier = Self::chat_list_mention_classifier(&account.account_id_hex);
        let storage = self.account_storage(label)?;
        let import = || {
            cgka_traits::StorageProvider::with_transaction(&storage, |storage| {
                let now = self.wall_now_seconds();
                let stitched_at = i64::try_from(now).unwrap_or(i64::MAX);
                let mut linked = false;
                for link in links.iter().rev() {
                    linked |= storage.ensure_hidden_reinit_predecessor_for_import(
                        &link.predecessor,
                        &link.successor,
                        link.old_epoch,
                        link.ciphersuite,
                        stitched_at,
                        (&account.account_id_hex, &mention_classifier),
                    )?;
                }
                let import = storage.app_storage().import_app_events_with_provenance(
                    group_id_hex,
                    source,
                    events,
                    now,
                )?;
                if import.update.changes.is_empty() {
                    if linked {
                        let head_hex = storage
                            .app_storage()
                            .resolve_reinit_lineage_head_hex_rw(group_id_hex)?;
                        let _ = storage.app_storage().sync_chat_list_row(
                            &account.account_id_hex,
                            &head_hex,
                            &mention_classifier,
                        )?;
                    }
                    return Ok((import.imported, None, linked));
                }
                let head_hex = storage
                    .app_storage()
                    .resolve_reinit_lineage_head_hex_rw(&import.update.group_id_hex)?;
                let mut storage_update = import.update;
                if head_hex != storage_update.group_id_hex {
                    storage_update.group_id_hex = head_hex;
                }
                self.app_projection_update(label, storage_update)
                    .map(|update| (import.imported, Some(update), linked))
            })
        };
        if links.is_empty() {
            return import();
        }
        // A prepended history hop shifts the display coordinates of existing rows.
        let policy = self.timeline_read_policy(label);
        policy.commit_timeline_change(|| {
            let result = import()?;
            if result.2 {
                policy
                    .revision
                    .send_modify(|revision| revision.lineage = revision.lineage.wrapping_add(1));
            }
            Ok(result)
        })
    }

    /// Reconcile a local publication with its engine-stamped source authority.
    /// A resolved verdict stays immutable across later echoes and admin changes.
    pub(crate) fn record_account_app_event_refreshing_moderation_grant(
        &self,
        label: &str,
        message: &AppMessageProjection,
    ) -> Result<AppProjectionUpdate, AppError> {
        self.record_account_app_event(label, message)
    }

    /// Finalize accepted source authority and retry outgoing byte promotion even
    /// when retention metadata was already committed by an earlier fanout pass.
    #[expect(
        clippy::too_many_arguments,
        reason = "source authority, retention metadata and promotion inputs come from separate fanout steps"
    )]
    pub(crate) fn finalize_account_app_event_source_retention(
        &self,
        label: &str,
        group_id_hex: &str,
        message_id_hex: &str,
        source_message_id_hex: Option<&str>,
        source_epoch: u64,
        retention: AppMessageRetentionDecision,
        authority: Option<cgka_traits::app_event::AppMessageAuthority>,
    ) -> Result<Option<AppProjectionUpdate>, AppError> {
        let observation = self
            .inner
            .product_analytics
            .operation(
                ProductFamily::MessageAction,
                "publication",
                ProductUnit::Transition,
            )
            .map(marmot_observability::ProductOperation::counts_only);
        let storage = self.account_storage(label)?;
        let update = cgka_traits::StorageProvider::with_transaction(&storage, |storage| {
            let authority_update = storage.app_storage().finalize_app_event_authority(
                group_id_hex,
                message_id_hex,
                authority,
            )?;
            let retention_update = storage.app_storage().finalize_app_event_source_retention(
                group_id_hex,
                message_id_hex,
                source_message_id_hex,
                source_epoch,
                retention,
            )?;
            storage
                .app_storage()
                .retain_attachment_uploads_after_commit(
                    group_id_hex,
                    message_id_hex,
                    self.wall_now_seconds(),
                    runtime::attachment_controls::default_policy(&self.inner.config).retained_bytes,
                );
            retention_update
                .or(authority_update)
                .map(|update| self.app_projection_update(label, update))
                .transpose()
        })?;
        // The worker promotes the message's staged uploads.
        self.inner.presentation_signals.wake_account(label);
        if update.is_some()
            && let Some(observation) = observation
        {
            observation.count("confirmed", ProductUnit::Transition, 1);
        }
        Ok(update)
    }

    pub(crate) fn invalidate_timeline_source_message(
        &self,
        label: &str,
        source_message_id_hex: &str,
        reason: &str,
    ) -> Result<Option<AppProjectionUpdate>, AppError> {
        let update = self
            .account_storage(label)?
            .app_storage()
            .invalidate_app_event_by_source(source_message_id_hex, reason)?;
        update
            .map(|update| self.app_projection_update(label, update))
            .transpose()
    }

    pub(crate) fn invalidate_timeline_app_event(
        &self,
        label: &str,
        group_id_hex: &str,
        message_id_hex: &str,
        reason: &str,
    ) -> Result<Option<AppProjectionUpdate>, AppError> {
        let update = self
            .account_storage(label)?
            .app_storage()
            .invalidate_app_event_by_message_id(group_id_hex, message_id_hex, reason)?;
        update
            .map(|update| self.app_projection_update(label, update))
            .transpose()
    }

    /// Clear a `local_publish_failed` retraction on one locally-sent row, so a
    /// fresh send intent for an id a failed send already retracted starts from a
    /// live pending row instead of a permanent tombstone, and so a retracted
    /// send that a relay later accepted stops claiming it reached no one.
    ///
    /// An exact retained-event retry reuses the failed send's id; identical
    /// independently authored chat messages within one second also share an id.
    /// `record_app_event`'s upsert keeps
    /// invalidation terminal, so the revival has to be explicit and has to carry
    /// evidence. Two callers hold some: the send path holds a fresh send intent,
    /// and publish finalization holds a relay acceptance of the row's own
    /// fanout. Replay seams (`observe_drained_session_events`, backfill, rejoin
    /// reprocessing) re-record rows without either and never call this.
    pub(crate) fn clear_timeline_local_publish_failure(
        &self,
        label: &str,
        group_id_hex: &str,
        message_id_hex: &str,
    ) -> Result<Option<AppProjectionUpdate>, AppError> {
        let update = self
            .account_storage(label)?
            .app_storage()
            .clear_local_publish_failure(group_id_hex, message_id_hex)?;
        update
            .map(|update| self.app_projection_update(label, update))
            .transpose()
    }

    /// Invalidate every synthesized group system row produced by a commit that
    /// fork recovery rolled back. One commit can have synthesized several rows
    /// (1:N), so this is a multi-row invalidation keyed on `origin_commit_id`.
    pub(crate) fn invalidate_timeline_origin_commit(
        &self,
        label: &str,
        origin_commit_id_hex: &str,
        reason: &str,
    ) -> Result<Option<AppProjectionUpdate>, AppError> {
        let update = self
            .account_storage(label)?
            .app_storage()
            .invalidate_app_events_by_origin_commit(origin_commit_id_hex, reason)?;
        update
            .map(|update| self.app_projection_update(label, update))
            .transpose()
    }

    /// Restore every synthesized group system row a branch-selection withdrawal
    /// tombstoned, after convergence re-adopted the commit that produced them.
    ///
    /// The inverse of [`Self::invalidate_timeline_origin_commit`], and scoped
    /// the same way `clear_timeline_local_publish_failure` is: only the one
    /// reason whose decision a later convergence pass can reverse is cleared,
    /// and only for the named commit. The engine's
    /// [`GroupEvent::GroupStateRevalidated`] is the evidence — re-recording the
    /// rows is not, which is why the upsert keeps them tombstoned.
    ///
    /// [`GroupEvent::GroupStateRevalidated`]: cgka_traits::engine::GroupEvent::GroupStateRevalidated
    pub(crate) fn revalidate_timeline_origin_commit(
        &self,
        label: &str,
        origin_commit_id_hex: &str,
    ) -> Result<Option<AppProjectionUpdate>, AppError> {
        let update = self
            .account_storage(label)?
            .app_storage()
            .clear_branch_selection_withdrawal_by_origin_commit(origin_commit_id_hex)?;
        update
            .map(|update| self.app_projection_update(label, update))
            .transpose()
    }

    /// Withdraw every accepted-but-unpublished send in a group whose outbound
    /// queue the engine has permanently discarded.
    ///
    /// A retained send derives as `pending`, which stays truthful for as long as
    /// convergence can still release it — including across an `Unrecoverable`
    /// halt, which a verified repair drains. Only the terminal changes named by
    /// [`terminates_local_outbound_queue`](crate::client) break that promise,
    /// and there the row would otherwise claim `pending` forever.
    ///
    /// The reason is [`LOCAL_PUBLISH_FAILED_REASON`], shared with the send-time
    /// retraction path: both mean "this send will never reach anyone", the
    /// app-facing state is identically `Failed`, and a distinct literal would
    /// have to be added to every derived-state allow-list in SQL to render the
    /// same thing. Splitting the reasons is a diagnostic-granularity follow-up.
    pub(crate) fn invalidate_timeline_pending_sends_for_group(
        &self,
        label: &str,
        group_id_hex: &str,
    ) -> Result<Option<AppProjectionUpdate>, AppError> {
        let update = self
            .account_storage(label)?
            .app_storage()
            .invalidate_pending_sent_app_events_for_group(
                group_id_hex,
                LOCAL_PUBLISH_FAILED_REASON,
            )?;
        update
            .map(|update| self.app_projection_update(label, update))
            .transpose()
    }

    /// Timeline-invalidation dispatch for one engine [`GroupEvent`], shared by
    /// the sync ingest loop and unit-testable without transport plumbing.
    ///
    /// - [`GroupEvent::AppMessageInvalidated`] withdraws the delivered app
    ///   message row addressed by its source message id.
    /// - [`GroupEvent::GroupStateInvalidated`] is the spec's explicit
    ///   state-notification withdrawal (convergence.md "Applying the selected
    ///   branch"): every kind-1210 system row stamped with the superseded
    ///   commit's `origin_commit_id` is invalidated — including rows the
    ///   account's own published-and-confirmed commit synthesized. The engine
    ///   pairs this event with the commit-rollback seam (`CommitRolledBack`),
    ///   so that commit-level event intentionally does NOT dispatch here: one
    ///   rollback must tombstone once, with one reason.
    /// - [`GroupEvent::QueuedIntentRefused`] for a send the group gained a
    ///   member it leaves out retracts the group's refused sends' rows; storage
    ///   settled their tokens when the engine retired them.
    /// - [`GroupEvent::GroupStateRevalidated`] takes that withdrawal back when
    ///   a later convergence pass re-adopts the commit. Storage-side
    ///   invalidation is terminal by default (#1608), so this explicitly
    ///   evidenced path is the only one that revives a branch-selection
    ///   tombstone.
    ///
    /// Every other event carries no timeline invalidation and returns `None`.
    pub(crate) fn projection_update_for_invalidation_event(
        &self,
        label: &str,
        event: &cgka_traits::engine::GroupEvent,
    ) -> Result<Option<AppProjectionUpdate>, AppError> {
        match event {
            cgka_traits::engine::GroupEvent::AppMessageInvalidated {
                message_id, reason, ..
            } => self.invalidate_timeline_source_message(
                label,
                &hex::encode(message_id.as_slice()),
                &format!("{reason:?}"),
            ),
            cgka_traits::engine::GroupEvent::GroupStateInvalidated {
                invalidated_commit_id,
                reason,
                ..
            } => self.invalidate_timeline_origin_commit(
                label,
                &hex::encode(invalidated_commit_id.as_slice()),
                &format!("{reason:?}"),
            ),
            cgka_traits::engine::GroupEvent::GroupStateRevalidated {
                revalidated_commit_id,
                ..
            } => self.revalidate_timeline_origin_commit(
                label,
                &hex::encode(revalidated_commit_id.as_slice()),
            ),
            cgka_traits::engine::GroupEvent::QueuedIntentRefused {
                group_id, reason, ..
            } if reason
                == cgka_traits::error::EngineError::AppMessageNewMembers.privacy_safe_kind() =>
            {
                self.retract_refused_local_sends(label, &hex::encode(group_id.as_slice()))
            }
            _ => Ok(None),
        }
    }

    fn app_projection_update(
        &self,
        label: &str,
        storage_update: TimelineProjectionUpdate,
    ) -> Result<AppProjectionUpdate, AppError> {
        let changed_message_ids = storage_update
            .changes
            .iter()
            .map(|change| match change {
                TimelineMessageChange::Upsert { message, .. } => message.message_id_hex.clone(),
                TimelineMessageChange::Remove { message_id_hex, .. } => message_id_hex.clone(),
            })
            .collect::<Vec<_>>();
        let (chat_list_row, content_changed) = self.refresh_chat_list_row_for_messages(
            label,
            &storage_update.group_id_hex,
            &changed_message_ids,
        )?;
        let projects_group_system_activity = chat_list_row
            .as_ref()
            .is_some_and(|row| row.conversation_kind == ChatConversationKind::Group);
        let chat_list_trigger = ChatListUpdateTrigger::from_timeline_changes(
            &storage_update.changes,
            projects_group_system_activity,
        );
        let chat_list_trigger =
            if content_changed && chat_list_trigger == ChatListUpdateTrigger::SnapshotRefresh {
                ChatListUpdateTrigger::LastMessageContentChanged
            } else {
                chat_list_trigger
            };
        let group_id_hex = chat_list_row
            .as_ref()
            .map_or(storage_update.group_id_hex, |row| row.group_id_hex.clone());
        Ok(AppProjectionUpdate {
            group_id_hex,
            timeline_messages: storage_update.messages,
            timeline_changes: storage_update.changes,
            chat_list_row,
            chat_list_trigger,
        })
    }

    fn timeline_read_policy(&self, label: &str) -> Arc<TimelineReadPolicy> {
        let mut policies = self
            .inner
            .timeline_read_policies
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(policy) = policies.get(label) {
            return policy.clone();
        }
        let policy = Arc::new(TimelineReadPolicy::default());
        policies.insert(label.to_owned(), policy.clone());
        policy
    }

    pub(crate) fn secure_prune_expired_account_app_events(
        &self,
        label: &str,
        group_id_hex: &str,
        now: u64,
    ) -> Result<SecureDeleteExpiredResult, AppError> {
        self.secure_prune_account_app_events_impl(label, group_id_hex, now, false)
    }

    pub(crate) fn secure_prune_read_expired_account_app_events(
        &self,
        label: &str,
        group_id_hex: &str,
        now: u64,
    ) -> Result<SecureDeleteExpiredResult, AppError> {
        self.secure_prune_account_app_events_impl(label, group_id_hex, now, true)
    }

    fn secure_prune_account_app_events_impl(
        &self,
        label: &str,
        group_id_hex: &str,
        now: u64,
        read_only: bool,
    ) -> Result<SecureDeleteExpiredResult, AppError> {
        let account = self.account_home().account(label)?;
        let classifier = Self::chat_list_mention_classifier(&account.account_id_hex);
        let storage = self.account_storage(&account.label)?.app_storage();
        let policy = self.timeline_read_policy(&account.label);
        policy.commit_timeline_change(|| {
            let bump_revision = || {
                policy
                    .revision
                    .send_modify(|revision| revision.prune = revision.prune.wrapping_add(1));
            };
            let result = if read_only {
                storage.secure_prune_read_expired_app_events_with_commit(
                    group_id_hex,
                    now,
                    &account.account_id_hex,
                    &classifier,
                    bump_revision,
                )?
            } else {
                storage.secure_prune_expired_app_events_with_commit(
                    group_id_hex,
                    now,
                    &account.account_id_hex,
                    &classifier,
                    bump_revision,
                )?
            };
            Ok(result.into())
        })
    }

    pub(crate) fn scrub_settled_deleted_account_app_events(
        &self,
        label: &str,
        group_id_hex: &str,
        settled_before_epoch: Option<u64>,
        retire_media_before_epoch: Option<u64>,
    ) -> Result<storage_sqlite::ScrubDeletedAppEventsResult, AppError> {
        let account = self.account_home().account(label)?;
        let storage = self.account_storage(&account.label)?;
        let result = storage.app_storage().scrub_settled_deleted_app_events(
            group_id_hex,
            settled_before_epoch,
            retire_media_before_epoch,
        )?;
        self.unlink_released_media_files(&account.label, &storage, &result.released_media_files);
        Ok(result)
    }

    pub(crate) fn scrub_deleted_account_app_events_by_control(
        &self,
        label: &str,
        group_id_hex: &str,
        control_message_id_hex: &str,
        retire_media_before_epoch: Option<u64>,
    ) -> Result<storage_sqlite::ScrubDeletedAppEventsResult, AppError> {
        let account = self.account_home().account(label)?;
        let storage = self.account_storage(&account.label)?;
        let result = storage.app_storage().scrub_deleted_app_events_by_control(
            group_id_hex,
            control_message_id_hex,
            retire_media_before_epoch,
        )?;
        self.unlink_released_media_files(&account.label, &storage, &result.released_media_files);
        Ok(result)
    }

    /// Drop one failed own send from storage; see
    /// [`SqliteAppStorage::discard_failed_send`](storage_sqlite::SqliteAppStorage::discard_failed_send).
    /// `None` when the row is not a failed own send.
    pub(crate) fn discard_failed_send(
        &self,
        label: &str,
        group_id_hex: &str,
        message_id_hex: &str,
    ) -> Result<Option<(SecurePruneAppEventsResult, AppProjectionUpdate)>, AppError> {
        let account = self.account_home().account(label)?;
        let classifier = Self::chat_list_mention_classifier(&account.account_id_hex);
        let discarded = self
            .account_storage(&account.label)?
            .app_storage()
            .discard_failed_send(
                group_id_hex,
                message_id_hex,
                &account.account_id_hex,
                &classifier,
            )?;
        discarded
            .map(|(outcome, update)| {
                Ok((outcome, self.app_projection_update(&account.label, update)?))
            })
            .transpose()
    }

    #[cfg(test)]
    pub(crate) fn set_inventory_snapshot_between_reads_for_test(
        &self,
        hook: Option<InventorySnapshotHook>,
    ) {
        *self
            .inner
            .inventory_snapshot_between_reads
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = hook;
    }

    #[cfg(test)]
    fn run_inventory_snapshot_between_reads_for_test(&self) {
        let hook = self
            .inner
            .inventory_snapshot_between_reads
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if let Some(hook) = hook {
            hook();
        }
    }

    #[cfg(test)]
    pub(crate) fn capture_durably_owned_key_packages_for_test(
        &self,
        label: &str,
    ) -> Result<Vec<KeyPackage>, AppError> {
        cgka_engine::key_package::durably_owned_key_packages(
            &self.account_storage(label)?,
            cgka_traits::group::ProtocolProfile::Current,
        )
        .map_err(|error| AppError::from(marmot_session::SessionError::from(error)))
    }

    #[cfg(test)]
    pub(crate) fn capture_key_package_lifecycle_for_test(
        &self,
        label: &str,
    ) -> Result<Option<cgka_traits::KeyPackageLifecycleState>, AppError> {
        Ok(self
            .account_storage(label)?
            .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)?)
    }

    #[cfg(test)]
    pub(crate) fn project_local_account_key_package_inventory_for_test(
        &self,
        label: &str,
        owned_key_packages: Vec<KeyPackage>,
        lifecycle: Option<cgka_traits::KeyPackageLifecycleState>,
    ) -> Result<Vec<AccountKeyPackageInventoryEntry>, AppError> {
        let lifecycles = lifecycle
            .into_iter()
            .map(|state| (cgka_traits::DEFAULT_CIPHERSUITE_ID, state))
            .collect();
        self.project_local_account_key_package_inventory(label, owned_key_packages, &lifecycles)
    }

    fn projection_status(&self, label: &str) -> Result<AppProjectionStatus, AppError> {
        // These probes use short-lived raw SQLite connections rather than the
        // cached handles. Admit the complete probe through the same lifecycle
        // gate so a status call already in flight cannot reopen either database
        // after terminal close has returned.
        let _lifecycle = self.begin_storage_open("projection status")?;
        let account_path = self.account_storage_path(label);
        let shared_path = self.shared_storage_path();
        Ok(AppProjectionStatus {
            account: AppDatabaseStatus {
                path: account_path.display().to_string(),
                exists: account_path.exists(),
                encrypted: sqlite_file_requires_key(&account_path),
            },
            shared: AppDatabaseStatus {
                path: shared_path.display().to_string(),
                exists: shared_path.exists(),
                encrypted: sqlite_file_requires_key(&shared_path),
            },
        })
    }

    fn relay_endpoints(&self) -> Vec<TransportEndpoint> {
        self.inner
            .relay_urls
            .iter()
            .cloned()
            .map(TransportEndpoint)
            .collect()
    }

    fn key_package_cache_dir(&self) -> PathBuf {
        self.inner.root.clone()
    }

    /// Whether `storage` is still the account's current cached handle:
    /// account removal evicts it, so a handle held across a removal (and any
    /// re-import at the same path) is no longer current.
    pub(crate) fn account_storage_is_current(
        &self,
        label: &str,
        storage: &SqliteAccountStorage,
    ) -> bool {
        Self::lock_current_account_storage(&self.inner.account_storages, label, storage).is_some()
    }

    /// Hold the cache entry stable until the caller publishes its result.
    fn lock_current_account_storage<'a>(
        storages: &'a Mutex<AccountStorages>,
        label: &str,
        storage: &SqliteAccountStorage,
    ) -> Option<std::sync::MutexGuard<'a, AccountStorages>> {
        let storages = storages
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        storages
            .get(label)
            .is_some_and(|cached| cached.shares_connection_with(storage))
            .then_some(storages)
    }

    fn rollback_unpublished_account_setup(&self, account: &AccountSummary) -> Result<(), AppError> {
        let label = &account.label;
        let mut ready = self.lock_account_state_for_cache_eviction();
        self.with_account_opens_blocked(label, || {
            self.account_home().rollback_account_setup(account, || {
                self.drop_account_caches_with_ready(label, &mut ready);
                self.remove_account_key_package_artifacts(label)
            })
        })
    }

    /// Delete an account: evict everything cached for `label`, then `remove`
    /// it from the account home.
    ///
    /// Nothing can reopen its databases in between. A handle opened there
    /// would outlive the files and stay cached, and an account added again
    /// under `label` would save to it and lose the data. An opener waits
    /// instead, then finds no account.
    fn evict_and_remove_account<T>(
        &self,
        label: &str,
        remove: impl FnOnce(&AccountHome) -> Result<T, AccountHomeError>,
    ) -> Result<T, AppError> {
        let mut ready = self.lock_account_state_for_cache_eviction();
        self.with_account_opens_blocked(label, || {
            self.drop_account_caches_with_ready(label, &mut ready);
            // Every account shares this lock, and deleting files takes time.
            drop(ready);
            self.remove_account_key_package_artifacts(label)?;
            Ok(remove(&self.account_home())?)
        })
    }

    /// Run `work` while no caller can open either of `label`'s databases.
    ///
    /// Lock order: account readiness, these open locks, then AccountHome's
    /// mutation lock, which an opener takes to load an external signer's
    /// secret. `work` must not wait for storage admission: `close_storage`
    /// may be waiting there for an opener that waits here.
    fn with_account_opens_blocked<T>(&self, label: &str, work: impl FnOnce() -> T) -> T {
        let storage = sqlcipher::database_open_lock(&self.account_storage_path(label));
        let _storage = storage.lock();
        let directory = sqlcipher::database_open_lock(&self.directory_cache_path(label));
        let _directory = directory.lock();
        work()
    }

    fn lock_account_state_for_cache_eviction(&self) -> std::sync::MutexGuard<'_, HashSet<String>> {
        #[cfg(test)]
        ACCOUNT_CACHE_EVICTION_LOCK_REQUESTED.with(|signal| {
            if let Some(signal) = signal.take() {
                let _ = signal.send(());
            }
        });
        self.inner
            .account_state_ready
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Evict every in-memory handle and warm flag bound to `label`, for an
    /// account that stays on disk. To delete the account as well, call
    /// [`Self::evict_and_remove_account`].
    fn drop_account_caches(&self, label: &str) {
        self.drop_account_caches_with_ready(
            label,
            &mut self.lock_account_state_for_cache_eviction(),
        );
    }

    fn drop_account_caches_with_ready(&self, label: &str, ready: &mut HashSet<String>) {
        // Close live bounded windows before a label can bind to another store.
        let _ = self
            .inner
            .presentation_signals
            .account_resets
            .send(label.to_owned());
        if let Ok(account) = self.account_home().account(label) {
            let _ = self.abort_public_indexer_copies_for_account(&account.account_id_hex);
            self.inner
                .relay_plane
                .evict_account_publish_client(&account.account_id_hex);
        }
        self.inner
            .account_storages
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(label);
        {
            // Evict and close under one lock, so no creator can observe the
            // empty entry before the latch is tripped.
            let mut stores = self
                .inner
                .account_media_stores
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            stores.remove(label);
            self.inner.close_registry.close(&media_close_key(label));
        }
        self.inner
            .legacy_media_migrations
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(label);
        self.inner
            .directory_caches
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(label);
        ready.remove(label);
        self.inner
            .chat_list_projection_warmed
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(label);
        self.inner
            .chat_list_projection_stale
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .forget(label);
    }

    fn shared_storage_path(&self) -> PathBuf {
        self.inner.root.join(SHARED_DB_FILE)
    }

    pub(crate) fn shared_storage(&self) -> Result<SqliteSharedStorage, AppError> {
        self.shared_storage_with_root().map(|open| open.storage)
    }

    fn shared_storage_with_root(&self) -> Result<OpenSharedStorage, AppError> {
        open_shared_storage_from_handles(
            &self.inner.root,
            &self.inner.storage_closed,
            &self.inner.storage_lifecycle,
            &self.inner.root_closers,
            &self.inner.shared_storage,
        )
    }

    fn relay_client_for_account_id(
        &self,
        account_id_hex: &str,
        signer: Arc<dyn transport_nostr_peeler::MarmotNostrSigner>,
    ) -> Arc<dyn NostrRelayClient> {
        let entry = self.account_publish_stop_entry_resolved(account_id_hex);
        let app = self.clone();
        let account_id_owned = account_id_hex.to_owned();
        // The publisher sends nothing once the account is unlinked, and no
        // event over a relay's known limit (mdk#2334).
        let guard = |client: Arc<dyn NostrRelayClient>| -> Arc<dyn NostrRelayClient> {
            let client = Arc::new(transport_nostr::KnownLimitPublishClient::new(
                client,
                self.relay_event_limits(),
            ));
            Arc::new(unlinked_publish_gate::UnlinkedPublishGate::for_account(
                client,
                app,
                account_id_owned,
                entry,
            ))
        };
        #[cfg(any(test, feature = "test-support"))]
        if let Some(client) = &self.inner.test_relay_client {
            return guard(client.clone());
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "the one place an account publisher is built, after the unlink check"
        )]
        let client = self
            .inner
            .relay_plane
            .account_publish_client(account_id_hex, signer);
        guard(client)
    }

    /// The relay event limits every publish of this app keeps to (mdk#2334):
    /// the deployment's, and for large events the relays' NIP-11 documents.
    fn relay_event_limits(&self) -> Arc<dyn transport_nostr::RelayEventLimits> {
        Arc::new(relay_event_limits::AppRelayEventLimits::new(
            &self.inner.config.deployment.relay_event_limits,
            self.inner.relay_caps.clone(),
            self.inner.config.relay_safety_policy(),
        ))
    }

    /// The time chat-list reads test mute expiry against (Unix ms). Live
    /// windows also wake by it, so a window and its reads agree on "now".
    pub(crate) fn chat_list_now_ms(&self) -> i64 {
        #[cfg(test)]
        if let Some((base_ms, started)) = self.inner.chat_list_virtual_clock {
            let elapsed = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);
            return base_ms.saturating_add(elapsed);
        }
        self.wall_now_ms()
    }

    /// Chat-list time starts at `base_ms` and follows tokio's clock, which a
    /// test pauses and advances. Call inside the test's runtime.
    #[cfg(test)]
    fn with_virtual_chat_list_clock(mut self, base_ms: i64) -> Self {
        self.inner_mut().chat_list_virtual_clock = Some((base_ms, tokio::time::Instant::now()));
        self
    }

    #[cfg(test)]
    pub(crate) fn with_test_blossom_transport(
        mut self,
        transport: crate::media::BlossomHttpTransport,
    ) -> Self {
        self.inner_mut().test_blossom_transport = Some(transport);
        self
    }

    #[cfg(any(test, feature = "test-support"))]
    fn with_test_relay_client<C>(mut self, client: Arc<C>) -> Self
    where
        C: NostrRelayClient + transport_nostr::DirectoryRelayFetcher + 'static,
    {
        let allow_loopback = self.inner.config.allow_loopback_relay_endpoints;
        let inner = self.inner_mut();
        inner.relay_plane = MarmotRelayPlane::new_with_directory_fetcher_for_test(
            None,
            client.clone(),
            client.clone(),
            allow_loopback,
        );
        if let Some(clock) = &inner.test_session_clock {
            inner
                .relay_plane
                .set_wall_clock_for_test(Arc::new(clock.clone()));
        }
        inner.test_relay_client = Some(client);
        self
    }

    #[cfg(test)]
    pub(crate) fn with_extra_supported_app_components_for_test(
        mut self,
        components: impl IntoIterator<Item = u16>,
    ) -> Self {
        self.inner_mut()
            .extra_supported_app_components
            .extend(components);
        self
    }

    /// Replace the relay plane and directory fetcher with an in-memory no-op
    /// client that performs zero DNS lookups and opens zero sockets, for
    /// offline boundary tests and fuzz harnesses.
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn with_offline_noop_relay_client_for_test(mut self) -> Self {
        self.inner_mut().relay_caps = relay_caps::RelayCapsCache::disabled_for_test();
        self.with_test_relay_client(Arc::new(OfflineNoopRelayClient::default()))
    }

    pub async fn register_external_signer<S>(
        &self,
        account_ref: &str,
        signer: S,
    ) -> Result<(), AppError>
    where
        S: ExternalAccountSigner + 'static,
    {
        let account = self.account_home().account(account_ref)?;
        if !account.external_signing {
            return Err(AppError::ExternalSignerUnavailable(account.account_id_hex));
        }
        let signer = Arc::new(signer);
        let public_key = signer
            .get_public_key()
            .await
            .map_err(external_signer_public_key_error)?;
        if public_key.to_hex() != account.account_id_hex {
            return Err(AppError::ExternalSignerMismatch);
        }
        self.pin_external_signer(&account.account_id_hex, public_key, signer);
        Ok(())
    }

    fn pin_external_signer(
        &self,
        account_id: &str,
        public_key: nostr::prelude::PublicKey,
        signer: Arc<dyn ExternalAccountSigner>,
    ) -> Option<Arc<dyn ExternalAccountSigner>> {
        let mut signers = self
            .inner
            .external_signers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let previous = match signers.entry(account_id.to_owned()) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.get().replace(signer),
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(RegisteredExternalSigner::new(public_key, signer));
                None
            }
        };
        drop(signers);
        self.inner
            .relay_plane
            .evict_account_publish_client(account_id);
        previous
    }

    fn account_signer_for_summary(
        &self,
        account: &AccountSummary,
    ) -> Result<AccountSigner, AppError> {
        if account.local_signing {
            return Ok(AccountSigner::Local(
                self.account_home().load_signing_keys(&account.label)?,
            ));
        }
        if account.external_signing {
            return self
                .inner
                .external_signers
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .get(&account.account_id_hex)
                .filter(|signer| signer.has_signer())
                .map(RegisteredExternalSigner::account_signer)
                .ok_or_else(|| {
                    AppError::ExternalSignerUnavailable(account.account_id_hex.clone())
                });
        }
        Err(AccountHomeError::SecretNotFound(account.account_id_hex.clone()).into())
    }

    /// Drop an account's registered external signer.
    ///
    /// Only account *removal* may call this. The registration is what makes an
    /// external-signer account reconcilable (see `has_external_signer`), so a
    /// reversible sign-out has to keep it or the account could never be signed
    /// back in without the host re-attaching its signer.
    pub(crate) fn forget_external_signer(&self, account_id_hex: &str) {
        self.inner
            .external_signers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(account_id_hex);
    }

    pub(crate) fn has_external_signer(&self, account_id_hex: &str) -> bool {
        self.inner
            .external_signers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(account_id_hex)
            .is_some_and(RegisteredExternalSigner::has_signer)
    }

    fn account_home(&self) -> AccountHome {
        self.inner.account_home.clone()
    }

    fn supported_app_component_ids(&self) -> Vec<u16> {
        let mut components = default_group_components();
        components.insert(GROUP_BLOSSOM_IMAGE_COMPONENT_ID);
        components.insert(NOSTR_ROUTING_COMPONENT_ID);
        components.insert(GROUP_MESSAGE_RETENTION_COMPONENT_ID);
        // Retired, but groups created before its retirement still require
        // it, so support stays advertised for them; new groups omit it.
        components.insert(AGENT_TEXT_STREAM_QUIC_COMPONENT_ID);
        components.insert(GROUP_AVATAR_URL_COMPONENT_ID);
        // Existing legacy groups continue to require V1, while fresh
        // current-profile groups require V2. Advertising both is support, not
        // negotiation: each group's required component id selects exactly one.
        components.insert(GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID);
        components.insert(GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID);
        // A new group requires account-devices when every founding device
        // advertises it (mdk#2628, item 2.3); an existing group gains it only
        // through an admin's activation (item 2.4). Advertising it makes
        // leaves eligible and lets this device join groups that require it.
        components.insert(ACCOUNT_DEVICES_COMPONENT_ID);
        components.insert(NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID);
        components.insert(LEAF_INSTANCE_COMPONENT_ID);
        // Advertise 0x8010 so leaves are eligible for ReInit upgrades, only
        // behind the post-quantum gate: a device with nothing to upgrade to
        // advertises nothing new. Founding 0x0001 groups do not require 0x8010
        // until an upgrade commits it.
        if self.reinit_upgrades_configured() {
            components.insert(GROUP_REINIT_COMPONENT_ID);
        }
        components.insert(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID);
        if self.device_groups_enabled() {
            components.insert(DEVICE_ROSTER_COMPONENT_ID);
        }
        #[cfg(test)]
        components.extend(self.inner.extra_supported_app_components.iter().copied());
        components.into_iter().collect()
    }

    /// Whether this device is configured for a ciphersuite a `ReInit` can
    /// upgrade the classical default to: the post-quantum rollout gate
    /// (#3973), off by default.
    fn reinit_upgrades_configured(&self) -> bool {
        marmot_session::reinit_upgrade_target(
            cgka_traits::DEFAULT_CIPHERSUITE_ID,
            &self.inner.config.supported_ciphersuites,
        )
        .is_some()
    }

    pub(crate) fn require_push_v2_only(&self) -> bool {
        self.inner.config.require_push_v2_only
    }

    /// Whether this device advertises the device roster and so can create and
    /// join its account's device group: unless the host turned device groups
    /// off (mdk#2628 D98).
    pub(crate) fn device_groups_enabled(&self) -> bool {
        self.inner.config.device_groups
    }

    /// Whether a user's Leave takes an admin account off the chat's admin
    /// list itself before its SelfRemove (mdk#2628 D99): only while device
    /// groups are on. Otherwise an admin's Leave is refused with
    /// `AdminCannotSelfRemove` until the host demotes the account
    /// (`self_demote_admin`), as before 0.15 (mdk#3014 interim). Fills
    /// [`conversation_presentation::ConversationAuthority::admin_leave_steps_down`].
    pub fn admin_leave_steps_down(&self) -> bool {
        self.device_groups_enabled()
    }

    /// The convergence settlement window the engine runs under, in
    /// milliseconds: the pinned v1 window, or a test-policy build's
    /// override, read as `open_account` reads it (mdk#970).
    pub(crate) fn settlement_quiescence_ms(&self) -> u64 {
        if cfg!(feature = "test-policy-overrides") {
            self.inner
                .config
                .dev_settlement_quiescence_ms
                .unwrap_or(marmot_session::V1_SETTLEMENT_QUIESCENCE_MS)
        } else {
            marmot_session::V1_SETTLEMENT_QUIESCENCE_MS
        }
    }

    fn key_package_metadata_matches_current_support(
        &self,
        metadata: &marmot_session::KeyPackageMetadata,
    ) -> bool {
        metadata.protocol_profile == cgka_traits::group::ProtocolProfile::Current
            && metadata.welcome_wrap_key.is_some()
            && self
                .supported_app_component_ids()
                .iter()
                .all(|component_id| metadata.app_components.contains(component_id))
    }

    fn new_nostr_routing(&self, relays: Option<Vec<String>>) -> Result<NostrRoutingV1, AppError> {
        let mut nostr_group_id = [0_u8; 32];
        OsRng.fill_bytes(&mut nostr_group_id);
        let relays = self
            .inner
            .config
            .relay_safety_policy()
            .sanitize_endpoints(
                relays
                    .unwrap_or_else(|| self.inner.relay_urls.clone())
                    .into_iter()
                    .map(TransportEndpoint)
                    .collect(),
                "group create",
            )
            .map_err(AppError::InvalidNostrRouting)?
            .into_iter()
            .map(|endpoint| endpoint.0)
            .collect();
        NostrRoutingV1::new(nostr_group_id, relays).map_err(AppError::InvalidNostrRouting)
    }
}

#[cfg(feature = "test-support")]
#[derive(Default)]
struct OfflineNoopRelayClient {
    messages: Arc<transport_nostr::test_support::ScriptedRelayMessages>,
}

#[cfg(feature = "test-support")]
#[async_trait]
impl transport_nostr::DirectoryRelayFetcher for OfflineNoopRelayClient {
    async fn fetch_directory_events(
        &self,
        _request: transport_nostr::DirectoryFetchRequest,
    ) -> Result<Vec<transport_nostr::DirectoryRelayEventRecord>, String> {
        Ok(Vec::new())
    }
}

#[cfg(feature = "test-support")]
#[async_trait]
impl NostrRelayClient for OfflineNoopRelayClient {
    fn relay_notification_source(
        &self,
    ) -> Option<Arc<dyn transport_nostr_adapter::NostrRelayNotificationSource>> {
        Some(self.messages.clone())
    }

    async fn reply_sent_nothing(
        &self,
        _account: Option<&MemberId>,
        _endpoint: &TransportEndpoint,
        subscription_id: &str,
    ) -> bool {
        self.messages.reply_sent_nothing(subscription_id)
    }

    async fn subscribe(
        &self,
        subscription: transport_nostr_adapter::NostrSubscription,
    ) -> Result<(), cgka_traits::TransportAdapterError> {
        let id = subscription.subscription_id();
        for endpoint in subscription.endpoints() {
            self.messages.eose(endpoint, &id);
        }
        Ok(())
    }

    async fn unsubscribe(
        &self,
        _subscription: transport_nostr_adapter::NostrSubscription,
    ) -> Result<(), cgka_traits::TransportAdapterError> {
        Ok(())
    }

    async fn unsubscribe_account(
        &self,
        _account_id: &MemberId,
        _replacements: &[transport_nostr_adapter::NostrSubscription],
    ) -> Result<(), cgka_traits::TransportAdapterError> {
        Ok(())
    }

    async fn publish_event_for_account(
        &self,
        _account_id: &MemberId,
        endpoints: &[TransportEndpoint],
        event: &NostrTransportEvent,
        required_acks: usize,
    ) -> Result<transport_nostr_adapter::NostrPublishOutcome, cgka_traits::TransportAdapterError>
    {
        self.publish_event(endpoints, event, required_acks).await
    }

    async fn publish_event(
        &self,
        endpoints: &[TransportEndpoint],
        _event: &NostrTransportEvent,
        _required_acks: usize,
    ) -> Result<transport_nostr_adapter::NostrPublishOutcome, cgka_traits::TransportAdapterError>
    {
        Ok(transport_nostr_adapter::NostrPublishOutcome::accepted(
            endpoints.to_vec(),
        ))
    }
}

pub(crate) fn external_signer_public_key_error(
    error: transport_nostr_peeler::MarmotSignerError,
) -> AppError {
    external_signer_error(error, "external signer public key")
}

pub(crate) fn external_signer_error(
    error: transport_nostr_peeler::MarmotSignerError,
    context: &str,
) -> AppError {
    if error.to_string().contains(EXTERNAL_SIGNER_REJECTED) {
        AppError::ExternalSignerRejected
    } else {
        AppError::Publish(format!("{context}: {error}"))
    }
}

fn open_shared_storage_from_handles(
    root: &Path,
    storage_closed: &AtomicBool,
    storage_lifecycle: &RwLock<()>,
    root_closers: &root_closers::RootClosers,
    shared_storage: &Mutex<Option<OpenSharedStorage>>,
) -> Result<OpenSharedStorage, AppError> {
    let check_open = || {
        if storage_closed.load(Ordering::Acquire) {
            return Err(AppError::from(cgka_traits::StorageError::Closed(
                "shared storage unavailable: app storage is closed".to_owned(),
            )));
        }
        Ok(())
    };
    check_open()?;
    if let Some(storage) = shared_storage
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .as_ref()
        .cloned()
    {
        return Ok(storage);
    }
    let lifecycle = storage_lifecycle
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    check_open()?;
    let _span = tracing::debug_span!(
        target: "marmot_app::storage",
        "shared_storage_open",
        method = "shared_storage"
    )
    .entered();
    // Open at the path captured by the host constructor. The private
    // store opener refuses an untrusted alias at that path.
    let storage = SqliteSharedStorage::open(root.join(SHARED_DB_FILE))?;
    // Relay-only development constructors can still supply relative paths.
    let root = if root.is_absolute() {
        Arc::from(root)
    } else {
        Arc::from(root.canonicalize()?)
    };
    root_closers.register(&lifecycle, storage.closer());
    let mut shared = shared_storage
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    Ok(shared
        .get_or_insert_with(|| OpenSharedStorage { root, storage })
        .clone())
}

/// The maintenance scheduling override a runtime should apply, if any.
/// Production always runs [`MaintenanceTiming::default`]: the knob is honored
/// only in explicit `test-policy-overrides` builds, and a configured value in
/// any other build is reported and ignored.
fn dev_maintenance_timing(config: &MarmotAppConfig) -> Option<MaintenanceTiming> {
    let timing = config.dev_maintenance_timing?;
    if cfg!(feature = "test-policy-overrides") {
        Some(timing)
    } else {
        tracing::warn!(
            target: "marmot_app",
            method = "open_account",
            "ignoring dev_maintenance_timing without test-policy-overrides; production maintenance windows required"
        );
        None
    }
}

fn app_feature_registry() -> FeatureRegistry {
    let mut registry = FeatureRegistry::new();
    registry.register(
        Feature("self-remove"),
        CapabilityRequirement {
            requires: Capability::Proposal(10),
            level: RequirementLevel::Required,
            description: "MIP-03 SelfRemove group departure",
        },
    );
    // The retired agent text stream component (0x8006) still requires the
    // `receive` role in every group created before its retirement, so every
    // leaf keeps advertising it; it needs no QUIC code. The retired `send` and
    // `fanout` roles are no longer advertised (agent-text-stream-quic-v1.md,
    // "Retirement").
    registry.register(
        AGENT_TEXT_STREAM_QUIC_RECEIVE_FEATURE,
        CapabilityRequirement {
            requires: AGENT_TEXT_STREAM_QUIC_RECEIVE_CAPABILITY,
            level: RequirementLevel::Optional,
            description: "retired agent text stream receive role",
        },
    );
    registry.register(
        cgka_traits::RATCHET_TREE_REFERENCE_FEATURE,
        CapabilityRequirement {
            requires: cgka_traits::RATCHET_TREE_REFERENCE_CAPABILITY,
            level: RequirementLevel::Optional,
            description: "external ratchet-tree reference receive support",
        },
    );
    registry.register(
        PUSH_NOTIFICATIONS_V2_FEATURE,
        CapabilityRequirement {
            requires: PUSH_NOTIFICATIONS_V2_CAPABILITY,
            level: RequirementLevel::Optional,
            description: "marmot-push-v2 leaf-authenticated PQ notification gossip",
        },
    );
    // Optional, so a group requires neither unless a create asks for it: the
    // push-v2 readiness check pins `0x8009` (client/push_v2_readiness.rs).
    registry.register(
        client::push_v2_readiness::ACCOUNT_IDENTITY_PROOF_V2_FEATURE,
        CapabilityRequirement {
            requires: Capability::AppComponent(
                cgka_traits::app_components::ACCOUNT_IDENTITY_PROOF_COMPONENT_ID,
            ),
            level: RequirementLevel::Optional,
            description: "account identity proof v2 (0x8009) group requirement",
        },
    );
    registry.register(
        client::push_v2_readiness::ACCOUNT_IDENTITY_PROOF_V3_FEATURE,
        CapabilityRequirement {
            requires: Capability::AppComponent(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID),
            level: RequirementLevel::Optional,
            description: "account identity proof v3 (0x8011) group requirement",
        },
    );
    registry
}

#[cfg(test)]
thread_local! {
    /// Runs once inside this thread's next chat-list refresh, after its
    /// generation snapshot and before it records the rebuild.
    static CHAT_LIST_REFRESH_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
    static ACCOUNT_CACHE_EVICTION_LOCK_REQUESTED: std::cell::Cell<Option<std::sync::mpsc::Sender<()>>> =
        const { std::cell::Cell::new(None) };
}

/// Per-account chat-list invalidation, as generations rather than a flag.
/// Each invalidation advances the account's generation; a rebuild records
/// the generation it snapshotted before it read anything. The list is stale
/// while the generation is ahead of the last one rebuilt, so an invalidation
/// that lands during a rebuild survives it (mdk#2923).
#[derive(Default)]
struct ChatListStaleness(HashMap<String, (u64, u64)>);

impl ChatListStaleness {
    /// Make `label`'s next read rebuild its chat list.
    fn invalidate(&mut self, label: &str) {
        let (generation, _) = self.0.entry(label.to_owned()).or_default();
        *generation += 1;
    }

    /// Whether an invalidation is newer than `label`'s last rebuild.
    fn is_stale(&self, label: &str) -> bool {
        self.0
            .get(label)
            .is_some_and(|(generation, rebuilt)| generation > rebuilt)
    }

    /// The generation a rebuild starting now covers.
    fn generation(&self, label: &str) -> u64 {
        self.0.get(label).map_or(0, |(generation, _)| *generation)
    }

    /// A rebuild that snapshotted `generation` finished. Concurrent rebuilds
    /// can finish out of order, so the newest snapshot wins.
    fn record_rebuilt(&mut self, label: &str, generation: u64) {
        if let Some((_, rebuilt)) = self.0.get_mut(label) {
            *rebuilt = (*rebuilt).max(generation);
        }
    }

    /// `label`'s caches were evicted. Advances the generation like an
    /// invalidation instead of removing it, so generations never go back:
    /// a refresh of the evicted incarnation still running holds an older
    /// snapshot and can never mark a later invalidation rebuilt.
    fn forget(&mut self, label: &str) {
        self.invalidate(label);
    }
}

#[derive(Clone)]
struct AppTransportRouting {
    inner: Arc<SharedAppRouting>,
}

/// One pointer per clone: every client and session carries the routing.
struct SharedAppRouting {
    state: RwLock<AppRoutingState>,
    /// Moves on every change of `state` ([`AppTransportRouting::version`]).
    version: std::sync::atomic::AtomicU64,
    /// Bumped when the account's routes change, and from the client's other
    /// recovery chokepoints. The account's recovery runner, if one runs,
    /// reads its debt again (mdk#2660 phase 4).
    recovery_runner_wake: tokio::sync::watch::Sender<u64>,
    /// Incremented on a genuine `ConnectivityRestored` edge so the account's
    /// recovery runner refreshes its per-spell reconnect-probe allowance
    /// across relays without weakening flap resistance between unrelated
    /// disconnects.
    recovery_runner_connectivity_restored: Arc<std::sync::atomic::AtomicU64>,
    /// Units whose standing live tail ended (on disconnect or post-EOSE
    /// `CLOSED`), queued for the account's recovery runner so coalesced
    /// EOSE+`CLOSED` sequences between two surveys still invalidate the unit's
    /// settled tail-less cutoff and trigger a paused status refresh.
    recovery_runner_ended_live_tails:
        Arc<Mutex<crate::client::history_recovery::recovery_runner::EndedLiveTails>>,
    /// What replacements changed that the account's recovery runner has not
    /// settled yet. `None` until a runner tracks them, so nothing is kept
    /// while none runs.
    route_changes: Mutex<Option<RouteChanges>>,
    /// The routes the account's recovery runner last found catching up;
    /// `None` until one has surveyed.
    recovery_runner_catching_up: tokio::sync::watch::Sender<
        Option<Arc<std::collections::BTreeSet<storage_sqlite::TransportReconciliationRoute>>>,
    >,
}

/// What routing replacements changed since the account's recovery runner
/// last settled them (mdk#2660 section 3), as (route, relay) pairs keyed as
/// the recovery ledger keys them ([`ledger_route_pairs`]). Not `Debug`: it
/// carries routes and relays.
#[derive(Default)]
pub(crate) struct RouteChanges {
    /// Each pair a replacement dropped, with the group it dropped from;
    /// `None` for the inbox. A rebuild of every group drops nothing here:
    /// only one group's own replacement, or the inbox's, may.
    pub(crate) dropped: BTreeSet<(Option<Vec<u8>>, TransportReconciliationRoute, String)>,
    /// Some route changed since the last settle, or tracking just began.
    pub(crate) changed: bool,
}

impl RouteChanges {
    fn record(
        &mut self,
        group: Option<&GroupId>,
        before: &BTreeSet<(TransportReconciliationRoute, String)>,
        after: &BTreeSet<(TransportReconciliationRoute, String)>,
    ) {
        self.dropped
            .extend(before.difference(after).map(|(route, relay)| {
                (
                    group.map(|group| group.as_slice().to_vec()),
                    route.clone(),
                    relay.clone(),
                )
            }));
        self.changed = true;
    }

    fn merge(&mut self, other: Self) {
        self.dropped.extend(other.dropped);
        self.changed |= other.changed;
    }
}

/// The (route, relay) pairs the recovery ledger keys `group_routes` and
/// `inbox` by: each group route with a 32-byte transport id, and the inbox,
/// with each relay spelled as the ledger spells it.
pub(crate) fn ledger_route_pairs<'a>(
    group_routes: impl IntoIterator<Item = &'a TransportGroupSubscription>,
    inbox: &[TransportEndpoint],
) -> BTreeSet<(TransportReconciliationRoute, String)> {
    let relay = |endpoint: &TransportEndpoint| transport_nostr::canonical_relay(endpoint.as_str());
    group_routes
        .into_iter()
        .filter_map(|route| {
            let id = <[u8; 32]>::try_from(route.transport_group_id.as_slice()).ok()?;
            Some(
                route.endpoints.iter().map(move |endpoint| {
                    (TransportReconciliationRoute::Group(id), relay(endpoint))
                }),
            )
        })
        .flatten()
        .chain(
            inbox
                .iter()
                .map(|endpoint| (TransportReconciliationRoute::Inbox, relay(endpoint))),
        )
        .collect()
}

/// A member's inbox route, or why a Welcome to them has none.
type InboxRoute = Result<Vec<TransportEndpoint>, MissingInboxRouteCause>;

#[derive(Clone, Debug)]
struct AppRoutingState {
    local_inbox_endpoints: Vec<TransportEndpoint>,
    key_package_endpoints: Vec<TransportEndpoint>,
    inbox_routes: HashMap<MemberId, InboxRoute>,
    group_routes: Vec<TransportGroupSubscription>,
    required_acks: usize,
}

/// Where every routing version comes from: one sequence for the process,
/// so no two routings, and no two states of one, share a version.
static ROUTING_VERSIONS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn next_routing_version() -> u64 {
    ROUTING_VERSIONS.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// A write lock on the routing that moves its version at the first mutable
/// borrow, before the change it allows: every change goes through one, and a
/// look that changes nothing leaves the version alone.
struct RoutingWrite<'a> {
    state: RwLockWriteGuard<'a, AppRoutingState>,
    version: &'a std::sync::atomic::AtomicU64,
    moved: bool,
}

impl std::ops::Deref for RoutingWrite<'_> {
    type Target = AppRoutingState;

    fn deref(&self) -> &AppRoutingState {
        &self.state
    }
}

impl std::ops::DerefMut for RoutingWrite<'_> {
    fn deref_mut(&mut self) -> &mut AppRoutingState {
        if !self.moved {
            self.moved = true;
            self.version
                .store(next_routing_version(), std::sync::atomic::Ordering::Release);
        }
        &mut self.state
    }
}

impl AppTransportRouting {
    fn new(state: AppRoutingState) -> Self {
        Self {
            inner: Arc::new(SharedAppRouting {
                state: RwLock::new(state),
                version: std::sync::atomic::AtomicU64::new(next_routing_version()),
                recovery_runner_wake: tokio::sync::watch::channel(0).0,
                recovery_runner_connectivity_restored: Arc::new(std::sync::atomic::AtomicU64::new(
                    0,
                )),
                recovery_runner_ended_live_tails: Arc::default(),
                route_changes: Mutex::default(),
                recovery_runner_catching_up: tokio::sync::watch::channel(None).0,
            }),
        }
    }

    /// Keep what replacements change from now on, for the account's recovery
    /// runner to settle. The first settle checks every route.
    fn track_route_changes(&self) {
        self.route_changes().get_or_insert_with(|| RouteChanges {
            changed: true,
            ..RouteChanges::default()
        });
    }

    /// What replacements changed since the last take, if a runner tracks them.
    fn take_route_changes(&self) -> Option<RouteChanges> {
        self.route_changes().as_mut().map(std::mem::take)
    }

    /// Put back changes a settle could not write, ahead of newer ones.
    fn restore_route_changes(&self, changes: RouteChanges) {
        if let Some(held) = self.route_changes().as_mut() {
            held.merge(changes);
        }
    }

    fn record_route_changes(&self, record: impl FnOnce(&mut RouteChanges)) {
        if let Some(changes) = self.route_changes().as_mut() {
            record(changes);
        }
    }

    fn route_changes(&self) -> std::sync::MutexGuard<'_, Option<RouteChanges>> {
        self.inner
            .route_changes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The sender a recovery runner wakes on.
    fn recovery_runner_wake(&self) -> tokio::sync::watch::Sender<u64> {
        self.inner.recovery_runner_wake.clone()
    }

    /// Generation counter incremented on `ConnectivityRestored` so the
    /// recovery runner refreshes its per-spell reconnect-probe allowance.
    fn recovery_runner_connectivity_restored(&self) -> Arc<std::sync::atomic::AtomicU64> {
        self.inner.recovery_runner_connectivity_restored.clone()
    }

    /// Pending ended live-tail units queued for the recovery runner.
    fn recovery_runner_ended_live_tails(
        &self,
    ) -> Arc<Mutex<crate::client::history_recovery::recovery_runner::EndedLiveTails>> {
        self.inner.recovery_runner_ended_live_tails.clone()
    }

    /// Record specific `(route, relay)` units whose standing live tail ended
    /// and wake the recovery runner.
    fn note_ended_live_tails(
        &self,
        units: impl IntoIterator<Item = crate::client::history_recovery::recovery_runner::UnitKey>,
    ) {
        self.inner
            .recovery_runner_ended_live_tails
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .record(units);
        self.wake_recovery_runner();
    }

    /// Record that ended live-tail tracking overflowed or reset, so the
    /// recovery runner must renew all windows and refresh status across
    /// current routes.
    fn note_ended_live_tails_all(&self) {
        self.inner
            .recovery_runner_ended_live_tails
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .record_all();
        self.wake_recovery_runner();
    }

    /// Signal a genuine `ConnectivityRestored` edge to the recovery runner and
    /// wake it.
    fn note_connectivity_restored(&self) {
        self.inner
            .recovery_runner_connectivity_restored
            .fetch_add(1, std::sync::atomic::Ordering::Release);
        self.wake_recovery_runner();
    }

    /// Where a recovery runner leaves what its last survey found catching up.
    fn recovery_runner_catching_up(
        &self,
    ) -> tokio::sync::watch::Sender<
        Option<Arc<std::collections::BTreeSet<storage_sqlite::TransportReconciliationRoute>>>,
    > {
        self.inner.recovery_runner_catching_up.clone()
    }

    /// A receiver that changes whenever the published value does: the first
    /// survey replaces `None` (an empty set included), and a later one
    /// publishes only when the set of routes with a required unit catching
    /// up changes. Which of a route's relays owe is not part of it.
    fn subscribe_recovery_runner_catching_up(
        &self,
    ) -> tokio::sync::watch::Receiver<
        Option<Arc<std::collections::BTreeSet<storage_sqlite::TransportReconciliationRoute>>>,
    > {
        self.inner.recovery_runner_catching_up.subscribe()
    }

    /// Wake the account's recovery runner, if one runs. Coalesces.
    fn wake_recovery_runner(&self) {
        self.inner
            .recovery_runner_wake
            .send_modify(|count| *count = count.wrapping_add(1));
    }

    /// Atomically replace every current/prior subscription for one group.
    /// Returns whether the desired route set, or the route leading it,
    /// differs from the installed one.
    ///
    /// The caller's order is kept: the current route leads and the retained
    /// routes follow, which is how the transport adapter tells them apart, so
    /// the current route resumes from the account cursor and each retained
    /// route from its own floor.
    fn replace_group_routes(
        &self,
        group_id: &GroupId,
        routes: Vec<TransportGroupSubscription>,
    ) -> bool {
        let mut state = self.write();
        let installed = ordered_group_subscriptions(
            state
                .group_routes
                .iter()
                .filter(|route| route.group_id == *group_id)
                .cloned()
                .collect(),
        );
        let routes = ordered_group_subscriptions(routes);
        let mut installed_set = installed.clone();
        let mut desired_set = routes.clone();
        normalize_group_subscriptions(&mut installed_set);
        normalize_group_subscriptions(&mut desired_set);
        if installed_set == desired_set && installed.first() == routes.first() {
            return false;
        }
        state
            .group_routes
            .retain(|route| route.group_id != *group_id);
        self.record_route_changes(|changes| {
            changes.record(
                Some(group_id),
                &ledger_route_pairs(&installed, &[]),
                &ledger_route_pairs(&routes, &[]),
            )
        });
        state.group_routes.extend(routes);
        drop(state);
        self.wake_recovery_runner();
        true
    }

    fn snapshot(&self) -> AppRoutingState {
        self.read().clone()
    }

    /// Replace one member's inbox route, or why there is none.
    fn replace_inbox_route(&self, member: MemberId, route: InboxRoute) {
        self.write().inbox_routes.insert(member, route);
    }

    /// Replace the account's KeyPackage publication endpoints when they changed.
    fn replace_key_package_endpoints(&self, endpoints: Vec<TransportEndpoint>) -> bool {
        let mut state = self.write();
        if state.key_package_endpoints == endpoints {
            return false;
        }
        state.key_package_endpoints = endpoints;
        true
    }

    fn replace(&self, state: AppRoutingState) {
        let mut installed = self.write();
        let routes_changed = installed.local_inbox_endpoints != state.local_inbox_endpoints
            || installed.group_routes != state.group_routes;
        if routes_changed {
            // A rebuild or a restore may leave a group out for a while, so
            // only the inbox drops anything here.
            self.record_route_changes(|changes| {
                changes.record(
                    None,
                    &ledger_route_pairs([], &installed.local_inbox_endpoints),
                    &ledger_route_pairs([], &state.local_inbox_endpoints),
                )
            });
        }
        *installed = state;
        drop(installed);
        if routes_changed {
            self.wake_recovery_runner();
        }
    }

    fn read(&self) -> RwLockReadGuard<'_, AppRoutingState> {
        self.inner
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The routing's version: it moves on every change of its state, and no
    /// other routing ever has it. Read it before reading the state, and what
    /// that read found holds while the version stays the one read: a change
    /// takes the write lock and moves the version before it changes anything,
    /// so a change the read missed moved the version after it was read
    /// (mdk#3273).
    pub(crate) fn version(&self) -> u64 {
        self.inner
            .version
            .load(std::sync::atomic::Ordering::Acquire)
    }

    pub(crate) fn group_subscriptions_for_group(
        &self,
        group_id: &GroupId,
    ) -> Vec<TransportGroupSubscription> {
        self.read()
            .group_routes
            .iter()
            .filter(|route| &route.group_id == group_id)
            .cloned()
            .collect()
    }

    fn write(&self) -> RoutingWrite<'_> {
        RoutingWrite {
            state: self
                .inner
                .state
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
            version: &self.inner.version,
            moved: false,
        }
    }
}

fn normalize_group_subscriptions(routes: &mut Vec<TransportGroupSubscription>) {
    for route in routes.iter_mut() {
        route.endpoints.sort();
        route.endpoints.dedup();
    }
    routes.sort_by(|left, right| {
        left.transport_group_id
            .cmp(&right.transport_group_id)
            .then_with(|| left.endpoints.cmp(&right.endpoints))
    });
    routes.dedup();
}

/// Canonical endpoints per route and no repeated route, in the caller's order.
fn ordered_group_subscriptions(
    routes: Vec<TransportGroupSubscription>,
) -> Vec<TransportGroupSubscription> {
    let mut ordered = Vec::<TransportGroupSubscription>::with_capacity(routes.len());
    for mut route in routes {
        route.endpoints.sort();
        route.endpoints.dedup();
        if !ordered.contains(&route) {
            ordered.push(route);
        }
    }
    ordered
}

impl TransportRoutingPolicy for AppTransportRouting {
    fn local_inbox_endpoints(&self) -> Vec<TransportEndpoint> {
        self.read().local_inbox_endpoints.clone()
    }

    fn key_package_endpoints(&self) -> Vec<TransportEndpoint> {
        self.read().key_package_endpoints.clone()
    }

    fn group_subscriptions(&self) -> Vec<TransportGroupSubscription> {
        self.read().group_routes.clone()
    }

    fn publish_target(
        &self,
        message: &TransportMessage,
    ) -> Result<TransportPublishTarget, TransportRoutingError> {
        match &message.envelope {
            TransportEnvelope::Welcome { recipient } => self.inbox_target(recipient),
            TransportEnvelope::GroupMessage { transport_group_id } => {
                let route = self
                    .read()
                    .group_routes
                    .iter()
                    .find(|route| route.transport_group_id == *transport_group_id)
                    .cloned()
                    .ok_or(TransportRoutingError::MissingGroupRoute)?;
                Ok(TransportPublishTarget::Group {
                    group_id: route.group_id,
                    transport_group_id: route.transport_group_id,
                    endpoints: route.endpoints,
                })
            }
        }
    }

    fn inbox_target(
        &self,
        recipient: &MemberId,
    ) -> Result<TransportPublishTarget, TransportRoutingError> {
        let endpoints = self
            .read()
            .inbox_routes
            .get(recipient)
            .cloned()
            .unwrap_or(Err(MissingInboxRouteCause::NoList))
            .map_err(TransportRoutingError::MissingInboxRoute)?;
        Ok(TransportPublishTarget::Inbox {
            recipient: recipient.clone(),
            endpoints,
        })
    }

    fn required_acks(&self, _target: &TransportPublishTarget) -> usize {
        self.read().required_acks
    }
}

#[derive(Clone)]
struct AppKeyPackagePublisher {
    app: MarmotApp,
    account_label: String,
    signer: AccountSigner,
}

impl AppKeyPackagePublisher {
    fn nostr_publication(
        &self,
        publication: &KeyPackagePublication,
    ) -> Result<NostrKeyPackagePublication, KeyPackagePublishError> {
        let metadata = key_package_metadata(&publication.key_package)
            .map_err(|e| KeyPackagePublishError::unexposed(e.to_string()))?;
        if metadata.protocol_profile != cgka_traits::group::ProtocolProfile::Current {
            return Err(KeyPackagePublishError::unexposed(
                "strict cutover forbids publishing a legacy KeyPackage",
            ));
        }
        let account_id_hex = hex::encode(publication.account_id.as_slice());
        if metadata.credential_identity_hex != account_id_hex {
            return Err(KeyPackagePublishError::unexposed(
                "KeyPackage credential identity does not match publication account",
            ));
        }
        Ok(NostrKeyPackagePublication {
            // A blank or over-long name is left out, never published truncated.
            client_name: self
                .app
                .inner
                .config
                .key_package_client_name
                .as_deref()
                .map(str::trim)
                .filter(|name| transport_nostr_adapter::is_valid_client_name(name))
                .map(str::to_owned),
            account_id: publication.account_id.clone(),
            key_package: publication.key_package.clone(),
            key_package_slot_id: publication.slot_id.clone(),
            key_package_ref: metadata.key_package_ref_hex,
            mls_ciphersuite: format!("0x{:04x}", metadata.ciphersuite),
            mls_extensions: metadata
                .mls_extensions
                .iter()
                .map(|id| format!("0x{id:04x}"))
                .collect(),
            mls_proposals: metadata
                .mls_proposals
                .iter()
                .map(|id| format!("0x{id:04x}"))
                .collect(),
            app_components: metadata
                .app_components
                .iter()
                .filter(|id| {
                    **id >= cgka_traits::app_components::PRIVATE_USE_APP_COMPONENT_ID_START
                })
                .map(|id| format!("0x{id:04x}"))
                .collect(),
            publish_endpoints: publication.endpoints.clone(),
        })
    }
}

#[async_trait]
impl KeyPackagePublisher for AppKeyPackagePublisher {
    fn legacy_slot_id(
        &self,
        account_id: &MemberId,
    ) -> Result<Option<String>, KeyPackagePublishError> {
        self.app
            .reusable_key_package_slot_id(&self.account_label, &hex::encode(account_id.as_slice()))
            .map_err(|error| KeyPackagePublishError::unexposed(error.to_string()))
    }

    async fn prepare_key_package(
        &self,
        publication: KeyPackagePublication,
    ) -> Result<cgka_traits::SignedPublicationArtifact, KeyPackagePublishError> {
        let nostr_publication = self.nostr_publication(&publication)?;
        let unsigned_dto = nostr_publication
            .to_event_at(publication.created_at.0)
            .map_err(|error| KeyPackagePublishError::unexposed(error.to_string()))?;
        let tags = unsigned_dto
            .tags
            .iter()
            .cloned()
            .map(Tag::parse)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| KeyPackagePublishError::unexposed(error.to_string()))?;
        let signer = self.signer.as_nostr_signer();
        let public_key = signer
            .get_public_key()
            .await
            .map_err(|error| KeyPackagePublishError::unexposed(error.to_string()))?;
        let mut unsigned = EventBuilder::new(
            Kind::Custom(KIND_MARMOT_KEY_PACKAGE as u16),
            unsigned_dto.content,
        )
        .tags(tags)
        .custom_created_at(NostrTimestamp::from_secs(publication.created_at.0))
        .finalize_unsigned(public_key);
        unsigned.ensure_id();
        let signed = signer
            .sign_event(unsigned)
            .await
            .map_err(|error| KeyPackagePublishError::unexposed(error.to_string()))?;
        let event = NostrTransportEvent::from_nostr_event(&signed)
            .map_err(|error| KeyPackagePublishError::unexposed(error.to_string()))?;
        Ok(cgka_traits::SignedPublicationArtifact {
            id: cgka_traits::MessageId::new(signed.id.to_bytes().to_vec()),
            created_at: publication.created_at,
            bytes: serde_json::to_vec(&event)
                .map_err(|error| KeyPackagePublishError::unexposed(error.to_string()))?,
        })
    }

    async fn publish_prepared_key_package(
        &self,
        publication: &KeyPackagePublication,
        artifact: &cgka_traits::SignedPublicationArtifact,
    ) -> Result<KeyPackagePublishReceipt, KeyPackagePublishError> {
        let mut nostr_publication = self.nostr_publication(publication)?;
        let event: NostrTransportEvent = serde_json::from_slice(&artifact.bytes)
            .map_err(|error| KeyPackagePublishError::unexposed(error.to_string()))?;
        // A retry belongs to its durable signed artifact, not the current host
        // config. An artifact whose tag the shared reader rejects no longer
        // matches its publication, so it is never resent. One signed before
        // names were bounded with a name over 64 bytes is such an artifact:
        // it is reported unusable, and the runtime replaces it with a freshly
        // signed KeyPackage (mdk#2628, D8).
        nostr_publication.client_name =
            transport_nostr_adapter::key_package_client_name(&event).map(str::to_owned);
        if event.id != hex::encode(artifact.id.as_slice())
            || event.created_at != artifact.created_at.0
        {
            return Err(KeyPackagePublishError::unexposed(
                "persisted KeyPackage event identity does not match lifecycle record",
            ));
        }
        if !nostr_publication
            .matches_prepared_event(&event)
            .map_err(|error| KeyPackagePublishError::unexposed(error.to_string()))?
        {
            return Err(KeyPackagePublishError::unusable_artifact(
                "persisted KeyPackage event no longer matches its publication",
            ));
        }
        let account_id_hex = hex::encode(publication.account_id.as_slice());
        let relay_client = self
            .app
            .relay_client_for_account_id(&account_id_hex, self.signer.as_nostr_signer());
        let publishing = match self.signer {
            AccountSigner::External(_) => nip46::Publication::begin(&self.app, &account_id_hex),
            AccountSigner::Local(_) => None,
        };
        let outcome = NostrKeyPackagePublisher::new(relay_client)
            .publish_prepared_key_package(&nostr_publication, &event)
            .await
            .map_err(|error| {
                let endpoint_failures = match &error {
                    cgka_traits::TransportAdapterError::PublishEndpoints(failure) => {
                        failure.endpoint_failures.clone()
                    }
                    _ => Vec::new(),
                };
                // A size refusal by every relay reaches the caller typed
                // (mdk#2334); the lifecycle sees the failure as before.
                KeyPackagePublishError::exposed(error.to_string())
                    .with_event_size_class(
                        error::publish_size_refusal(&error).map(|cause| cause.size_class),
                    )
                    .with_endpoint_failures(endpoint_failures)
            })?;
        drop(publishing);
        let accepted = outcome
            .accepted
            .into_iter()
            .map(|receipt| receipt.endpoint)
            .collect::<Vec<_>>();
        let failed = outcome
            .failed
            .into_iter()
            .map(|failure| failure.endpoint)
            .collect::<Vec<_>>();

        // SQLCipher lifecycle state remains authoritative. This directory row
        // is only a best-effort projection for local invite lookups, which
        // otherwise could reuse a consumed package until the next relay fetch.
        if !accepted.is_empty() {
            let relay_lists = self
                .app
                .directory()
                .account_relay_list_status_for_account_id(&account_id_hex)
                .unwrap_or_else(|_| AccountRelayListStatus::empty());
            let fetched = FetchedKeyPackage {
                account_id_hex,
                key_package: publication.key_package.clone(),
                key_package_id: publication.slot_id.clone(),
                key_package_ref_hex: nostr_publication.key_package_ref,
                key_package_event_id: hex::encode(artifact.id.as_slice()),
                created_at: artifact.created_at.0,
                source_relays: accepted.iter().map(|endpoint| endpoint.0.clone()).collect(),
                relay_lists,
            };
            if self
                .app
                .directory()
                .remember_directory_key_package(&fetched)
                .is_err()
            {
                tracing::warn!(
                    target: "marmot_app::key_packages",
                    method = "publish_prepared_key_package",
                    "acknowledged key package directory projection remains stale"
                );
            }
        }

        Ok(KeyPackagePublishReceipt { accepted, failed })
    }

    async fn withdraw_key_package_slot(
        &self,
        withdrawal: &KeyPackageSlotWithdrawal,
    ) -> Result<KeyPackagePublishReceipt, KeyPackagePublishError> {
        let event = transport_nostr_adapter::key_package_slot_deletion_event(
            &withdrawal.account_id,
            &withdrawal.slot_id,
            withdrawal.created_at.0,
        );
        Ok(self
            .publish_deletion_request(
                &withdrawal.account_id,
                event,
                &withdrawal.endpoints,
                "key package slot withdrawal",
            )
            .await)
    }

    async fn delete_key_package_event(
        &self,
        deletion: &KeyPackageEventDeletion,
    ) -> Result<KeyPackagePublishReceipt, KeyPackagePublishError> {
        let event = transport_nostr_adapter::key_package_event_deletion_event(
            &deletion.account_id,
            &hex::encode(deletion.event_id.as_slice()),
            deletion.created_at.0,
        );
        Ok(self
            .publish_deletion_request(
                &deletion.account_id,
                event,
                &deletion.endpoints,
                "key package event deletion",
            )
            .await)
    }
}

impl AppKeyPackagePublisher {
    /// Send one deletion request to each of `endpoints`, each checked on its
    /// own: an unusable endpoint must not stop the deletion at the others,
    /// and one relay's acknowledgement must not cancel the send to the rest.
    async fn publish_deletion_request(
        &self,
        account_id: &MemberId,
        event: transport_nostr_peeler::NostrTransportEvent,
        endpoints: &[TransportEndpoint],
        purpose: &'static str,
    ) -> KeyPackagePublishReceipt {
        let mut failed = Vec::new();
        let mut requests: Vec<NostrEventPublishRequest> = Vec::new();
        for endpoint in endpoints {
            match self
                .app
                .inner
                .relay_plane
                .sanitize_relay_endpoints(vec![endpoint.clone()], purpose)
            {
                Ok(endpoints) => {
                    if !requests
                        .iter()
                        .any(|request| request.endpoints == endpoints)
                    {
                        requests.push(NostrEventPublishRequest {
                            endpoints,
                            event: event.clone(),
                            required_acks: 1,
                        });
                    }
                }
                Err(_) => failed.push(endpoint.clone()),
            }
        }
        let relay_client = self.app.relay_client_for_account_id(
            &hex::encode(account_id.as_slice()),
            self.signer.as_nostr_signer(),
        );
        let mut outcomes = relay_client
            .publish_events_for_account(account_id, &requests)
            .await
            .into_iter();
        let mut accepted = Vec::new();
        for request in requests {
            match outcomes.next() {
                Some(Ok(outcome)) if !outcome.accepted.is_empty() => {
                    accepted.extend(outcome.accepted.into_iter().map(|receipt| receipt.endpoint))
                }
                _ => failed.extend(request.endpoints),
            }
        }
        KeyPackagePublishReceipt { accepted, failed }
    }
}

fn empty_key_package_lifecycle(stable_slot_id: String) -> cgka_traits::KeyPackageLifecycleState {
    cgka_traits::KeyPackageLifecycleState::slot_only(stable_slot_id)
}

/// The coverage ledger's key for a route the relay plane placed a delivery
/// on.
pub(crate) fn reconciliation_route(
    route: transport_nostr::DeliveryRoute,
) -> storage_sqlite::TransportReconciliationRoute {
    match route {
        transport_nostr::DeliveryRoute::Inbox => {
            storage_sqlite::TransportReconciliationRoute::Inbox
        }
        transport_nostr::DeliveryRoute::Group(id) => {
            storage_sqlite::TransportReconciliationRoute::Group(id)
        }
    }
}

// Storage lists every route a loss generation the plane records may name.
const _: () = assert!(transport_nostr::MAX_DELIVERY_LOSS_ROUTES == storage_sqlite::MAX_LOSS_ROUTES);

fn unix_now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// The relay `since` for group history anchored at `anchor_secs`, a Welcome's
/// creation or a route switch: the anchor less
/// [`HISTORY_FLOOR_CLOCK_SKEW_ALLOWANCE`].
pub(crate) fn history_floor(anchor_secs: u64) -> cgka_traits::transport::Timestamp {
    cgka_traits::transport::Timestamp(
        anchor_secs.saturating_sub(HISTORY_FLOOR_CLOCK_SKEW_ALLOWANCE.as_secs()),
    )
}

/// The last second a retained route owes recovered history: its switch plus
/// [`HISTORY_FLOOR_CLOCK_SKEW_ALLOWANCE`], from its subscription floor
/// ([`history_floor`] of that switch). Later traffic there comes from members
/// that have not applied the switch, and its live subscription delivers it.
pub(crate) fn retained_route_goal_until(retained_since: cgka_traits::transport::Timestamp) -> u64 {
    retained_since
        .0
        .saturating_add(2 * HISTORY_FLOOR_CLOCK_SKEW_ALLOWANCE.as_secs())
}

fn sqlite_file_requires_key(path: &Path) -> bool {
    if !path.exists() {
        return false;
    }
    Connection::open(path)
        .and_then(|conn| {
            conn.query_row("SELECT count(*) FROM sqlite_master", [], |row| {
                row.get::<_, i64>(0)
            })
        })
        .is_err()
}

fn nip65_relay_set_from_state(state: &AccountRelayListState) -> NostrNip65RelaySet {
    let (reads, writes) = if state.read_relays.is_empty() && state.write_relays.is_empty() {
        (&state.relays, &state.relays)
    } else {
        (&state.read_relays, &state.write_relays)
    };
    NostrNip65RelaySet {
        read_relays: transport_endpoints(reads),
        write_relays: transport_endpoints(writes),
    }
}

fn nip65_relay_set_preserving_roles(
    current: &AccountRelayListState,
    requested_relays: Vec<TransportEndpoint>,
) -> NostrNip65RelaySet {
    let current = nip65_relay_set_from_state(current);
    let mut next = NostrNip65RelaySet::default();
    for endpoint in unique_transport_endpoints(requested_relays) {
        let was_read = current.read_relays.contains(&endpoint);
        let was_write = current.write_relays.contains(&endpoint);
        if !was_read && !was_write {
            next.read_relays.push(endpoint.clone());
            next.write_relays.push(endpoint);
            continue;
        }
        if was_read {
            next.read_relays.push(endpoint.clone());
        }
        if was_write {
            next.write_relays.push(endpoint);
        }
    }
    next
}

fn unique_transport_endpoints(
    endpoints: impl IntoIterator<Item = TransportEndpoint>,
) -> Vec<TransportEndpoint> {
    let mut unique = Vec::new();
    for endpoint in endpoints {
        if !unique.contains(&endpoint) {
            unique.push(endpoint);
        }
    }
    unique
}

/// When to date the version that replaces one from `replaces`: now, or the
/// second after it if that is later. Relays keep the later version and, of two
/// from the same second, the one with the lower event id, so a tie can lose.
pub(crate) fn next_version_at(now: u64, replaces: u64) -> u64 {
    now.max(replaces.saturating_add(1))
}

async fn sign_replaceable_identity_event_at(
    signer: Arc<dyn transport_nostr_peeler::MarmotNostrSigner>,
    event: &NostrTransportEvent,
    created_at: u64,
) -> Result<NostrTransportEvent, AppError> {
    let unsigned = NostrTransportEvent::new_unsigned_at(
        event.pubkey.clone(),
        event.kind,
        event.tags.clone(),
        event.content.clone(),
        created_at,
    );
    sign_account_publication_event(signer, &unsigned).await
}

async fn sign_account_publication_event(
    signer: Arc<dyn transport_nostr_peeler::MarmotNostrSigner>,
    event: &NostrTransportEvent,
) -> Result<NostrTransportEvent, AppError> {
    transport_nostr_adapter::sign_transport_event_for_publish(signer, event)
        .await
        .map_err(|_| AppError::Publish("could not sign public directory event".into()))
}

async fn publish_public_indexer_copies(
    relay_client: &dyn NostrRelayClient,
    account_id: &MemberId,
    events: &[NostrTransportEvent],
    indexers: &[TransportEndpoint],
) {
    let mut requests = Vec::with_capacity(events.len() * indexers.len());
    for indexer in indexers {
        for event in events {
            requests.push(NostrEventPublishRequest {
                endpoints: vec![indexer.clone()],
                event: event.clone(),
                required_acks: 1,
            });
        }
    }
    if requests.is_empty() {
        return;
    }
    let outcomes = relay_client
        .publish_events_for_account(account_id, &requests)
        .await;
    if outcomes.len() != requests.len() {
        tracing::warn!(
            target: "marmot_app",
            method = "publish_public_indexer_copies",
            expected = requests.len(),
            actual = outcomes.len(),
            "public directory indexer publication returned incomplete outcomes"
        );
    }
    observe_public_indexer_outcomes(outcomes);
}

fn observe_public_indexer_outcomes(
    outcomes: impl IntoIterator<
        Item = Result<
            transport_nostr_adapter::NostrPublishOutcome,
            cgka_traits::TransportAdapterError,
        >,
    >,
) {
    let mut accepted = 0_usize;
    let mut failed = 0_usize;
    for outcome in outcomes {
        if outcome.is_ok_and(|result| !result.accepted.is_empty()) {
            accepted += 1;
        } else {
            failed += 1;
        }
    }
    if failed != 0 {
        tracing::warn!(
            target: "marmot_app",
            method = "observe_public_indexer_outcomes",
            accepted,
            failed,
            "public directory indexer publication was incomplete"
        );
    }
}

fn read_json<T: for<'de> Deserialize<'de>>(path: impl AsRef<Path>) -> Result<T, AppError> {
    let bytes = fs::read(path)?;
    Ok(serde_json::from_slice(&bytes)?)
}

#[cfg(test)]
#[expect(
    clippy::disallowed_methods,
    reason = "test fixtures create files, directories and sockets under temporary directories"
)]
fn write_json<T: Serialize>(path: impl AsRef<Path>, value: &T) -> Result<(), AppError> {
    let path = path.as_ref();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(value)?;
    fs::write(path, bytes)?;
    Ok(())
}

#[cfg(test)]
mod tests;

pub use cgka_traits::reporting::ReportReason;
pub use runtime::{LocalAvatarRead, MAX_AVATAR_BATCH_BYTES, MAX_AVATAR_BATCH_ITEMS};
pub use storage_sqlite::{
    AutoFetchHostPolicy, AutoFetchNetworkRule, AutoFetchSenderAudience, AutomaticFetchPolicy,
    AvatarAcquisitionState, AvatarAssetPresentation, AvatarAssetRef, AvatarAssetStatus,
    AvatarAssetTarget, AvatarAvailability, PolicyBlockReason, RuntimeNetworkClass,
};
pub use storage_sqlite::{ContentReport, ContentReportPage, ReportDismissal, ReportDismissalPage};

pub use runtime::{
    AttachmentAssetRef, AttachmentAutomaticPermission, AttachmentBodyRemoval,
    AttachmentBodyRemovalPage, AttachmentBodyRemovalState, AttachmentCategory, AttachmentControl,
    AttachmentDownloadPolicy, AttachmentEntry, AttachmentHistoryCursor, AttachmentHistoryVersion,
    AttachmentLocalAsset, AttachmentLocalTarget, AttachmentPage, AttachmentPageRead,
    AttachmentRole, AttachmentTransferState, AttachmentTransferStatus, AutomaticAttachmentRequest,
    MAX_ATTACHMENT_ASSET_LOOKUPS, MAX_ATTACHMENT_HISTORY_PAGE, MAX_ATTACHMENT_LOCAL_READ_BYTES,
    RetainedAttachmentAsset, RuntimeAttachmentTransferSubscription,
};
pub use runtime::{
    AttachmentKeepMedia, AttachmentMigrationState, AttachmentStorageUsage, ChatAttachmentUsage,
    ChatUsageCursor, MAX_MESSAGE_DRAFT_ATTACHMENT_FILE_BYTES, MAX_MESSAGE_DRAFT_ATTACHMENTS,
    MessageDraftAttachmentFileRequest, RetainedAttachmentSummary, RetainedSizeCursor,
};

pub use runtime::{
    AccountAttachmentCursor, AccountAttachmentEntry, AccountAttachmentPage,
    AccountAttachmentPageRead, AccountAttachmentQuery, AccountAttachmentVersion,
};

/// Read every KeyPackage slot of `account_id_hex` from the relays its
/// KeyPackages are listed on. With `cancel`, the read stops between stages
/// and returns `None`: before each stage starts, and during the slot fetch,
/// which writes nothing. A relay-list discovery fetch, which writes the
/// directory's store, runs to its end once it has started (mdk#3466).
pub(crate) async fn read_account_key_package_slots(
    directory: &nostr_directory::Directory<MarmotApp>,
    relay_plane: &MarmotRelayPlane,
    account_id_hex: &str,
    own_slot: Option<&str>,
    cancel: Option<&tokio_util::sync::CancellationToken>,
) -> Option<Result<nostr_directory::AccountKeyPackageSlots, AppError>> {
    read_account_key_package_slots_with_secondary(
        directory,
        relay_plane,
        account_id_hex,
        own_slot,
        &[],
        cancel,
    )
    .await
}

/// [`read_account_key_package_slots`] also querying every derived secondary
/// slot in `own_secondary_slots` individually.
pub(crate) async fn read_account_key_package_slots_with_secondary(
    directory: &nostr_directory::Directory<MarmotApp>,
    relay_plane: &MarmotRelayPlane,
    account_id_hex: &str,
    own_slot: Option<&str>,
    own_secondary_slots: &[String],
    cancel: Option<&tokio_util::sync::CancellationToken>,
) -> Option<Result<nostr_directory::AccountKeyPackageSlots, AppError>> {
    async {
        let Some((source_relays, listed)) =
            key_package_source_relays(directory, relay_plane, account_id_hex, Vec::new(), cancel)
                .await?
        else {
            return Ok(None);
        };
        let fetch = directory.read_account_key_package_slots_with_secondary(
            account_id_hex,
            &source_relays,
            own_slot,
            own_secondary_slots,
        );
        let mut slots = match cancel {
            Some(cancel) => tokio::select! {
                biased;
                () = cancel.cancelled() => return Ok(None),
                slots = fetch => slots?,
            },
            None => fetch.await?,
        };
        slots.complete &= listed;
        // A relay's own finished read still shows what that relay serves, so
        // the relays it found empty stand.
        if let Some(own_slot) = slots.own_slot.as_mut() {
            own_slot.complete &= listed;
        }
        for own_secondary in slots.own_secondary_slots.values_mut() {
            own_secondary.complete &= listed;
        }
        Ok(Some(slots))
    }
    .await
    .transpose()
}

/// The relays `account_id_hex`'s KeyPackages are listed from, and whether
/// those are the account's own listed relays rather than the configured
/// directory relays it falls back to. `None` when `cancel` stopped it
/// before a stage.
async fn key_package_source_relays(
    directory: &nostr_directory::Directory<MarmotApp>,
    relay_plane: &MarmotRelayPlane,
    account_id_hex: &str,
    bootstrap_relays: Vec<TransportEndpoint>,
    cancel: Option<&tokio_util::sync::CancellationToken>,
) -> Result<Option<(Vec<TransportEndpoint>, bool)>, AppError> {
    let cancelled = || cancel.is_some_and(tokio_util::sync::CancellationToken::is_cancelled);
    if cancelled() {
        return Ok(None);
    }
    let has_explicit_bootstrap_relays = !bootstrap_relays.is_empty();
    let mut relay_lists = if has_explicit_bootstrap_relays {
        directory
            .fetch_account_relay_list_status_for_account_id(account_id_hex, bootstrap_relays)
            .await?
    } else {
        directory.account_relay_list_status_for_account_id(account_id_hex)?
    };
    // Discover the account's NIP-65 list via default relays when it is not
    // cached yet, mirroring fetch_latest_key_package_for_account_id. We never
    // normally pull KeyPackage events from the account's own NIP-65 relays.
    // When that published route exists but every endpoint is unusable, use
    // the configured directory relays as the same operational fallback used
    // when local accounts publish a KeyPackage without rewriting NIP-65.
    if !has_explicit_bootstrap_relays && relay_lists.nip65.relays.is_empty() {
        let discovery_relays = directory.directory_source_relays(&[]);
        if !discovery_relays.is_empty() {
            if cancelled() {
                return Ok(None);
            }
            relay_lists = directory
                .fetch_account_relay_list_status_for_account_id(account_id_hex, discovery_relays)
                .await?;
        }
    }
    let mut source_relays = relay_plane.retain_safe_discovered_endpoints(
        relay_lists
            .nip65
            .relays
            .into_iter()
            .map(TransportEndpoint)
            .collect(),
        "account key package listing",
    );
    let listed = !source_relays.is_empty();
    if !listed {
        source_relays = directory.directory_source_relays(&[]);
    }
    if source_relays.is_empty() {
        return Err(AppError::MissingRelayLists(vec![
            MissingRelayListKind::Nip65,
        ]));
    }
    Ok(Some((source_relays, listed)))
}

//! # cgka-traits
//!
//! Shared trait surface and cross-boundary value types for the CGKA engine,
//! transport peeler, and storage backends.
//!
//! This crate is the one dependency anything crossing a seam should import.

pub mod agent_events;
pub mod agent_text_stream;
pub mod app_components;
pub mod app_event;
pub mod capabilities;
pub mod convergence_pass;
pub mod engine;
pub mod engine_state;
pub mod error;
pub mod group;
pub mod group_context;
pub mod group_recovery;
pub mod ingest;
pub mod maintenance;
pub mod message;
pub mod peeler;
pub mod polls;
pub mod push_notifications;
pub mod ratchet_tree_reference;
pub mod sibling_recovery;
pub mod storage;
pub mod threads;
pub mod transport;
pub mod transport_adapter;
pub mod types;
pub mod welcome;

pub use agent_events::{
    AGENT_EVENT_MAX_BYTES, AgentEventError, AgentItem, AgentItemState, AgentRequest,
    MARMOT_APP_EVENT_KIND_AGENT_ITEM, MARMOT_APP_EVENT_KIND_AGENT_REQUEST, agent_item_reply_target,
    agent_item_thread_parent, is_agent_own_thread_comment,
};
pub use agent_text_stream::{
    AGENT_TEXT_STREAM_COMPONENT_STATE_LEN, AGENT_TEXT_STREAM_MAX_PADDING_BUCKET_BYTES,
    AGENT_TEXT_STREAM_MAX_PLAINTEXT_FRAME_LEN, AGENT_TEXT_STREAM_MAX_REPLAY_TTL_SECS,
    AGENT_TEXT_STREAM_QUIC_FANOUT_FEATURE, AGENT_TEXT_STREAM_QUIC_RECEIVE_FEATURE,
    AGENT_TEXT_STREAM_QUIC_SEND_FEATURE, AGENT_TEXT_STREAM_ROLE_FANOUT,
    AGENT_TEXT_STREAM_ROLE_MASK, AGENT_TEXT_STREAM_ROLE_RECEIVE, AGENT_TEXT_STREAM_ROLE_SEND,
    AgentTextStreamPolicyError, AgentTextStreamQuicPolicyV1,
};
pub use app_components::{
    AGENT_TEXT_STREAM_QUIC_COMPONENT, AGENT_TEXT_STREAM_QUIC_COMPONENT_ID,
    APP_COMPONENTS_COMPONENT_ID, AppComponentData, AppComponentId, AppComponentSet,
    GROUP_ADMIN_POLICY_COMPONENT, GROUP_ADMIN_POLICY_COMPONENT_ID, GROUP_BLOSSOM_IMAGE_COMPONENT,
    GROUP_BLOSSOM_IMAGE_COMPONENT_ID, GROUP_MESSAGE_RETENTION_COMPONENT,
    GROUP_MESSAGE_RETENTION_COMPONENT_ID, GROUP_PROFILE_COMPONENT, GROUP_PROFILE_COMPONENT_ID,
    GROUP_REINIT_COMPONENT, GROUP_REINIT_COMPONENT_ID, LEAF_INSTANCE_COMPONENT,
    LEAF_INSTANCE_COMPONENT_ID, LEAF_INSTANCE_ID_LEN, LeafInstanceV1, NOSTR_ROUTING_COMPONENT,
    NOSTR_ROUTING_COMPONENT_ID, NOSTR_WELCOME_WRAP_KEY_COMPONENT,
    NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID, NostrRoutingV1, NostrWelcomeWrapKeyV1,
    SAFE_AAD_COMPONENT_ID, SUITE_SLOT_DERIVATION_DOMAIN, decode_components_list,
    decode_leaf_instance_v1, decode_nostr_routing_v1, decode_nostr_welcome_wrap_key_v1,
    decode_quic_varint, default_group_components, derive_suite_slot, derive_suite_slot_hex,
    encode_component_vectors, encode_components_list, encode_leaf_instance_v1,
    encode_nostr_routing_v1, encode_nostr_welcome_wrap_key_v1, parse_canonical_slot_id,
};
pub use app_event::{
    AppMessageRetentionDecision, EVENT_REF_TAG, GROUP_SYSTEM_TYPE_GROUP_DISBANDED,
    GROUP_SYSTEM_TYPE_GROUP_REINITIALIZED, GROUP_SYSTEM_TYPE_TAG,
    MARMOT_APP_EVENT_KIND_AGENT_STREAM_START, MARMOT_APP_EVENT_KIND_CHAT,
    MARMOT_APP_EVENT_KIND_DELETE, MARMOT_APP_EVENT_KIND_GROUP_SYSTEM,
    MARMOT_APP_EVENT_KIND_HISTORY_DELIVERY, MARMOT_APP_EVENT_KIND_REACTION, MarmotAppEvent,
    MarmotAppEventError, MarmotAppEventJsonError, QUOTE_REF_TAG, canonical_event_id,
    group_system_canonical_id, group_system_event_material,
};
pub use capabilities::{
    Capability, CapabilityRequirement, Feature, FeatureStatus, GroupCapabilities, RequirementLevel,
    TransportKind,
};
pub use convergence_pass::{
    ConvergenceCutoffCause, ConvergencePassMember, ConvergencePassMemberRole, ConvergencePassPhase,
    ConvergencePassRetry, ConvergencePassStep, DurableConvergencePass,
};
pub use engine::{
    AutoPublish, CgkaEngine, ChosenGroup, CommitOrderingKey, CommitOrderingPriority,
    CreateGroupOptions, CreateGroupRequest, EncryptedMediaSecret, EpochPin, FoundingLink,
    GroupEvent, GroupStateChange, KeyPackage, KeyPackageSource, OutboundWelcome, SealedWelcome,
    SendAcceptDisposition, SendIntent, SendResult, WelcomeMetadata,
};
pub use engine_state::{
    Disbanded, EpochState, GroupLifecycleState, InvalidTransition, Merging, PendingPublish,
    PendingStateRef, PendingWelcomeState, Recovering, Reinitialized, StagedCommitHandle,
    WelcomeState,
};
pub use error::{EngineError, PeelerError};
pub use group::{
    DisbandTombstone, Group, GroupReInitLineage, GroupReInitLineageEdge, Member, ReInitTombstone,
};
pub use group_context::{GroupContext, GroupContextSnapshot, SecretBytes};
pub use group_recovery::{
    AuthenticatedGroupRecovery, GroupMemberRecovery, GroupRecoveryBody, GroupRecoveryMessage,
    GroupRecoverySource, MAX_GROUP_RECOVERY_BODY_BYTES, MAX_GROUP_RECOVERY_GROUP_ID_BYTES,
    MAX_GROUP_RECOVERY_KEY_PACKAGE_BYTES, MAX_GROUP_RECOVERY_SIGNATURE_BYTES,
    group_recovery_grant_bytes,
};
pub use ingest::{
    DeferredStallEvidence, DeferredStallRow, IngestOutcome, InputRejectionCategory,
    LocalIngestState, PeeledContent, PeeledMessage, PqWelcomeProvenance, ProposalRejectionCategory,
    StaleReason,
};
pub use maintenance::{
    DurableGroupEvolution, DurableTransportFanout, EntropySource, GroupEvolutionPhase,
    GroupEvolutionSemantic, GroupMaintenanceState, GroupMaintenanceStatus,
    KEY_PACKAGE_REPLACEMENT_GRACE_SECS, KeyPackageLifecycleState, MaintenanceObligation,
    MaintenancePhase, MaintenanceRunSummary, MaintenanceTrigger, MonotonicClock, OsEntropy,
    PendingKeyPackageReplacement, PeriodicMaintenancePolicy, PostJoinHistoryFetch,
    PostJoinHistoryFetchCompletion, PostJoinHistoryFetchOutcome, ReInitAutoUpgrade,
    ReInitAutoUpgradeRequest, ReInitAutoUpgradeStep, ReInitPhase2Undeliverable,
    RetainedKeyPackagePrivateMaterial, SendMaintenanceDisposition, SignedPublicationArtifact,
    SystemWallClock, TransportFanoutAttemptState, TransportFanoutSchedule, TransportFanoutTarget,
    WallClock,
};
pub use message::{
    MessageRecord, MessageState, OwnApplicationConvergenceStamp, OwnCommitConvergenceStamp,
    StoredMessagePayload,
};
pub use peeler::{
    GroupMessageMetadata, InboxSealer, LocalWelcomeWrapKey, PQ_WELCOME_DELIVERY_KIND_PUBLISHED,
    PQ_WELCOME_DELIVERY_KIND_REINIT, PqWelcomeWrapTarget, TransportPeeler,
    WelcomeAuthorBlockChecker, WelcomeReceivePolicy, WelcomeWrapKeySource,
};
pub use polls::{
    MARMOT_APP_EVENT_KIND_POLL, MARMOT_APP_EVENT_KIND_POLL_RESPONSE, PollDefinition, PollError,
    PollOptionDefinition, PollOptionResult, PollProjection, PollType, PollVote, PollVotePage,
    parse_poll, parse_poll_response, poll_response_tags, poll_tags, validate_poll_response,
    validate_poll_selection,
};
pub use push_notifications::{
    PUSH_ENCRYPTED_TOKEN_V2_LEN, PUSH_LOCAL_TOKEN_FINGERPRINT_V1_DOMAIN,
    PUSH_NOTIFICATIONS_V2_CAPABILITY, PUSH_NOTIFICATIONS_V2_EXTENSION_TYPE,
    PUSH_NOTIFICATIONS_V2_FEATURE, PUSH_PLATFORM_APNS_BYTE, PUSH_PLATFORM_FCM_BYTE,
    PUSH_RECORD_DIGEST_V2_DOMAIN, PUSH_RECORD_V2_MAX_GROUP_ID_LEN, PUSH_RECORD_V2_MAX_OWNER_TS,
    PUSH_RECORD_V2_MAX_RELAY_HINT_LEN, PUSH_RECORD_V2_MAX_SIG_KEY_LEN, PUSH_RECORD_V2_MAX_SIG_LEN,
    PUSH_RECORD_V2_MIN_GROUP_ID_LEN, PUSH_RECORD_V2_MIN_SIG_KEY_LEN, PUSH_RECORD_V2_MLS_SIGN_LABEL,
    PUSH_RECORD_V2_SIGN_LABEL, PUSH_REMOVAL_FALLBACK_FINGERPRINT_V1_DOMAIN,
    PUSH_TOKEN_FINGERPRINT_MAX_TOKEN_LEN, PUSH_TOKEN_FINGERPRINT_V1_DOMAIN, PUSH_V2_KEM_ID,
    PushRecordTypeV2, PushSignedRecordV2, PushSignedRecordV2Payload, encode_push_signed_record_v2,
    format_push_token_fingerprint, local_push_token_fingerprint_v1,
    local_push_token_fingerprint_v1_str, push_record_v2_sign_content, push_token_fingerprint_v1,
    push_token_fingerprint_v1_str, push_v2_have_prefix, record_digest_v2,
    removal_fallback_push_token_fingerprint_v1_str,
};
pub use ratchet_tree_reference::{
    OutboundRatchetTreeBlob, OutboundRatchetTreeBlobMetadata, OutboundRatchetTreeBlobState,
    OutboundRatchetTreeMode, PendingRatchetTreeRef, RATCHET_TREE_AEAD_AAD,
    RATCHET_TREE_CUSTODY_REPAIR_CHECK_INTERVAL_SECS, RATCHET_TREE_CUSTODY_RETENTION_SECS,
    RATCHET_TREE_EXPORTER_CONTEXT, RATCHET_TREE_EXPORTER_LABEL,
    RATCHET_TREE_INLINE_THRESHOLD_BYTES, RATCHET_TREE_MAX_LOCATOR_KIND_LEN,
    RATCHET_TREE_MAX_LOCATOR_VALUE_LEN, RATCHET_TREE_MAX_LOCATORS,
    RATCHET_TREE_MAX_UPLOAD_ENDPOINTS, RATCHET_TREE_MIN_BLOB_SIZE,
    RATCHET_TREE_REFERENCE_CAPABILITY, RATCHET_TREE_REFERENCE_EXTENSION_TYPE,
    RATCHET_TREE_REFERENCE_FEATURE, RATCHET_TREE_REFERENCE_VERSION, RatchetTreeBlobUploadError,
    RatchetTreeBlobUploader, RatchetTreeCustodyPolicy, RatchetTreeInviteCustodyRecord,
    RatchetTreeInviteCustodyState, RatchetTreeLocator, RatchetTreeReference,
};
pub use sibling_recovery::{
    ActiveSiblingRecoveryGrant, ExpectedSiblingRecoveryGrant, KIND_SIBLING_RECOVERY,
    MAX_RETAINED_SIBLING_RECOVERY_SUPERSEDED_PAIRS, MAX_SIBLING_RECOVERY_BODY_BYTES,
    MAX_SIBLING_RECOVERY_CONTROL_BODY_BYTES, MAX_SIBLING_RECOVERY_GROUP_ID_BYTES,
    MAX_SIBLING_RECOVERY_JSON_INTEGER, MAX_SIBLING_RECOVERY_KEY_PACKAGE_BYTES,
    MAX_SIBLING_RECOVERY_KEY_PACKAGE_LIFETIME_SECS, RetainedSiblingRecoveryPair,
    SIBLING_RECOVERY_GRANT_TBS_DOMAIN, SIBLING_RECOVERY_KEY_PACKAGE_MIN_MARGIN_SECS,
    SIBLING_RECOVERY_MAX_RECEIVE_TTL_SECS, SIBLING_RECOVERY_MAX_SEND_TTL_SECS,
    SIBLING_RECOVERY_WIRE_VERSION, SiblingRecoveryGrantOptions, SiblingRecoveryIneligibleReason,
    SiblingRecoveryJoinOutcome, SiblingRecoveryProbeEvaluation, SiblingRecoveryStageOutcome,
    sibling_recovery_grant_tbs,
};
pub use storage::{
    CommittedMembers, CommittedRoster, CommittedRosterStorage, CommittedRosterWrite,
    ConvergencePassStorage, DEFAULT_CIPHERSUITE_ID, DisbandCandidate, DisbandCandidateStorage,
    DisbandFailureReason, DisbandRequest, DisbandRequestStatus, DisbandRequestStorage,
    DisbandTombstoneStorage, ED25519_SIGNATURE_SCHEME_ID, GroupStorage, HydrationMessages,
    LeaveRequest, LeaveRequestStorage, MaintenanceStorage, MessageStorage, OpenMlsContentFilter,
    OutboundFanoutStorage, OutboundIntentStorage, QueuedOutboundIntent, RatchetTreeCustodyStorage,
    RosterRevision, SiblingRecoveryGrantStorage, StorageError, StorageProvider, StorageResult,
    WelcomeStorage,
};
pub use threads::{
    NIP22_COMMENT_KIND, is_chat_message, is_nip22_comment, thread_message_parent, thread_root_tag,
};
pub use transport::{
    EncryptedPayload, Timestamp, TransportEnvelope, TransportMessage, TransportSource,
};
pub use transport_adapter::{
    CommitRefusalCause, EventSizeClass, EventSizeLimits, FanoutAcknowledgement, FanoutMlsState,
    FanoutPendingKind, FanoutTargetStatus, OutboundApplicationMessage, OutboundFanout,
    OutboundFanoutOutcome, OversizedArtifact, PublicationObservation, RefusedTarget,
    TransportAccountActivation, TransportAdapter, TransportAdapterError, TransportDelivery,
    TransportDeliveryPlane, TransportDeliverySource, TransportEndpoint, TransportEndpointAckKind,
    TransportEndpointFailure, TransportEndpointFailureKind, TransportEndpointReceipt,
    TransportEndpointRejectionCategory, TransportGroupSubscription, TransportGroupSync,
    TransportPublishFailure, TransportPublishReport, TransportPublishRequest,
    TransportPublishTarget, TransportReadBack, TransportWireMetadata, WelcomeSizeCheck,
    collapse_publish_failure_summaries,
};
pub use types::{Backend, EpochId, GroupId, MemberId, MessageId};
pub use welcome::PendingWelcome;

pub mod reporting;

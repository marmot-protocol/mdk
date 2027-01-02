//! Account-device runtime and session for Marmot.
//!
//! The runtime ([`AccountDeviceRuntime`]) is the app-level coordination over
//! one account-device session: it opens the session from a [`SessionConfig`],
//! then drives transport account activation, transport routing, KeyPackage
//! publication, and publish confirmation or rollback. The session wires the
//! engine to encrypted SQLite storage. It is private: hosts reach it only
//! through the runtime, and the `test-support` feature re-exports it as
//! `AccountDeviceSession` for tests that drive it directly (mdk#2602).

mod error;
mod key_package;
mod recovery_key;
mod routing;
mod runtime;
mod session;
mod time;

/// Where a group's published answers stand (mdk#3273); see
/// [`AccountDeviceRuntime::group_change_generations`].
pub use cgka_engine::change_generation::{ChangeStamp, GroupChangeGeneration};
/// The owned KeyPackages with how long the list holds (mdk#3273); see
/// [`AccountDeviceRuntime::durably_owned_key_packages_with_validity`].
pub use cgka_engine::key_package::OwnedKeyPackages;
pub use cgka_engine::private_key_packages::{
    RecoverySignerCandidate, collect_group_recovery_signers, reclaim_unused_signers,
};
pub use error::{AccountError, AccountResult};
pub use key_package::{
    KeyPackageEventDeletion, KeyPackagePublication, KeyPackagePublishError,
    KeyPackagePublishReceipt, KeyPackagePublisher, KeyPackageSlotWithdrawal,
    NoopKeyPackagePublisher,
};
pub use recovery_key::{
    DecodedRecoveryPublicKey, RECOVERY_KEY_V1_PUBLIC_LEN, RECOVERY_KEY_V2_DEFAULT_TAGGED_LEN,
    RecoveryKeyHpkeSuite, RecoveryKeyVersion, parse_recovery_public_key, recovery_key_version,
    seal_to_recovery_key,
};
pub use routing::{
    MissingInboxRouteCause, StaticTransportRouting, TransportRoutingError, TransportRoutingPolicy,
};
pub use runtime::{
    AccountDeviceEffects, AccountDeviceRuntime, AccountIngestEffects, AccountIngestPhase,
    CompletedOutboundFanoutTail, CompletedWelcomePublishTask, DeviceRosterEdit,
    DeviceRosterEditBlocked, DeviceSelfReport, FailedApplicationMessage, ForeignSlotOutcome,
    ForeignSlotPublication, GroupMaintenanceRows, GroupRejoinStatus,
    INVITE_DELIVERY_RETENTION_SECS, InlineWelcomeDecision, KeyPackageCatchUpPlan,
    MaintenanceActivity, MaintenanceAttemptDuration, MaintenanceDue, MaintenanceTiming,
    OversizedArtifact, OversizedEvent, PendingCommit, PendingCommitState, PendingResolution,
    PreparedOutboundFanoutTail, PreparedSessionCommit, PreparedSessionSend,
    PreparedWelcomePublishTask, PublicationProgressGuard, PublishFailure,
    PublishedApplicationMessage, QUEUED_RATCHET_TREE_UPLOAD_MAX_ATTEMPTS, ReInitAutoUpgradeTiers,
    SiblingRecoveryCommitStatus, SiblingRecoveryPublishOutcome, UndeliveredCommit,
    UnresolvedApplicationMessage, UnresolvedPublish, UnresolvedPublishReason, WallClockWindow,
    WelcomeDeliveryFailure, WelcomeDeliveryOutcome, WelcomeRouteLookup, WelcomeRouteLookupPlan,
    reinit_upgrade_target,
};
pub use session::{
    CreateGroupEffects, FoundingInlineMeasurement, GroupAuthorityView, HydrationProgress,
    PublishWork, QueuedIntentRef, RatchetTreeCustody, RatchetTreeCustodyReconcileSummary,
    ReInitPhase2DeliveryMeasurement, ReInitPhase2InlineMeasurement, SessionConfig, SessionEffects,
    SessionError, SessionOpenTimings, SessionPreparedFoundingCreate, SessionPreparedReInitPhase2,
    SessionRatchetTreeCustody, SessionResult,
};
// The session and the types only its own API hands out, for tests that drive
// it directly. Production reaches the session only through the runtime.
#[cfg(feature = "test-support")]
pub use cgka_engine::convergence_clock::{
    ConvergenceClock, ConvergenceTime, ManualConvergenceClock,
};
#[cfg(feature = "test-support")]
pub use session::{AccountDeviceSession, IngestEffects};
// Engine items the session's API exposes, re-exported so hosts need not name
// the engine (mdk#2602).
pub use cgka_engine::engine::preferred_ciphersuite_ids;
pub use cgka_engine::reinit::{
    KIND_REINIT_KEY_PACKAGE_OFFER, KIND_REINIT_KEY_PACKAGE_REQUEST,
    reinit_tombstone_encrypted_media_v2_blossom_endpoints,
};
pub use cgka_engine::{
    is_post_quantum_ciphersuite_id, known_secondary_ciphersuite_ids, sibling_recovery_welcome_id,
};
pub use cgka_traits::peeler::WelcomeReceivePolicy;
pub use session::{
    AccountIdentityProofRequest, AccountIdentityProofSigner, AccountIdentityProofV3ClassicalSigner,
    AccountIdentityProofV3Request, AccountIdentityProofV3Signer, CanonicalGroupMembership,
    CanonicalPushLeafV2, CanonicalizationPolicy, FeatureRegistry, GroupAuthoritySnapshot,
    GroupLeafPqKeyInfo, GroupPushV2Context, KeyPackageMetadata, KeyPackageRequirements,
    MlDsa44ProofKeyPair, OwedSiblingWelcome, OwedSiblingWelcomePeek, PendingPostLinkSiblingWelcome,
    PendingPostLinkSiblingWelcomes, PushRecordV2VerificationInput, RatchetTreeBlobError,
    RatchetTreeBlobKey, RatchetTreeFetchInspection, RejoinRatchetTreeResolution,
    SiblingWelcomeResendOutcome, SignedPushRecordV2, V1_SETTLEMENT_QUIESCENCE_MS,
    VerifiedPushRecordV2, WelcomeDeliveryIndex, WelcomeWithdrawal, application_message_len,
    decrypt_and_verify_ratchet_tree_blob, durably_owned_key_packages, encrypt_ratchet_tree_blob,
    key_package_metadata, padded_len, private_key_package_metadata,
};
pub use session::{
    ActiveSiblingRecoveryGrant, ExpectedSiblingRecoveryGrant, KIND_SIBLING_RECOVERY,
    MAX_RETAINED_SIBLING_RECOVERY_SUPERSEDED_PAIRS, MAX_SIBLING_RECOVERY_BODY_BYTES,
    MAX_SIBLING_RECOVERY_CONTROL_BODY_BYTES, RetainedSiblingRecoveryPair,
    SIBLING_RECOVERY_MAX_RECEIVE_TTL_SECS, SIBLING_RECOVERY_MAX_SEND_TTL_SECS,
    SIBLING_RECOVERY_WELCOME_SOURCE, SIBLING_RECOVERY_WIRE_VERSION, SiblingRecoveryGrant,
    SiblingRecoveryGrantOptions, SiblingRecoveryIneligibleReason, SiblingRecoveryJoinOutcome,
    SiblingRecoveryMessage, SiblingRecoveryOffer, SiblingRecoveryProbe,
    SiblingRecoveryProbeEvaluation, SiblingRecoveryProbeTip, SiblingRecoveryStageOutcome,
    SiblingRecoveryWelcome,
};
pub use session::{
    KIND_PRIVATE_KEY_PACKAGE_HAND_OFF, KIND_PRIVATE_KEY_PACKAGE_REQUEST, KIND_SIBLING_WELCOME,
    MAX_HAND_OFF_KEY_PACKAGES, MAX_HAND_OFF_RAW_BYTES, MAX_PRIVATE_KEY_PACKAGE_WANT,
    PRIVATE_KEY_PACKAGE_STOCK_LOW, PRIVATE_KEY_PACKAGE_STOCK_TARGET, PrivateKeyPackageHandOff,
    PrivateKeyPackageRequest, SiblingWelcome, hand_off_encoded_len, partition_hand_off_batches,
    private_key_package_ciphersuite_id, private_key_package_stock,
    private_key_package_stock_for_ciphersuite, validate_received_private_key_package,
    validate_received_private_key_package_for_ciphersuite,
};
pub use session::{RECOVERY_V1_ENTROPY_LEN, RECOVERY_V2_ENTROPY_LEN};
pub use time::{
    EntropySource, MonotonicClock, OsEntropy, SystemMonotonicClock, SystemWallClock, WallClock,
};

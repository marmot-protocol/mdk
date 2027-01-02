//! Production-shaped account-device session wrapper.
//!
//! This module wires an OpenMLS-backed engine to SQLCipher storage for one
//! Marmot account-device identity. Transport remains injected through
//! `TransportPeeler` for group messages and `InboxSealer` for the account
//! inbox, which this session owns; actual network publish and relay sync stay
//! above this module.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    path::PathBuf,
    sync::Arc,
};

// Engine items the session's API exposes, re-exported so hosts need not name
// the engine (mdk#2602).
pub use cgka_engine::GroupLeafPqKeyInfo;
pub use cgka_engine::KeyPackageMetadata;
pub use cgka_engine::account_identity_proof::{
    AccountIdentityProofRequest, AccountIdentityProofSigner, AccountIdentityProofV3ClassicalSigner,
    AccountIdentityProofV3Request, AccountIdentityProofV3Signer, MlDsa44ProofKeyPair,
};
pub use cgka_engine::application_message_len;
pub use cgka_engine::canonicalization::{CanonicalizationPolicy, V1_SETTLEMENT_QUIESCENCE_MS};
use cgka_engine::engine::AuditedIngest;
pub(crate) use cgka_engine::engine::UnsealedOwedWelcome;
pub(crate) use cgka_engine::engine::{
    OutboundWelcomeStatus, OutboundWelcomeWork, WelcomeSettlement,
};
pub use cgka_engine::engine::{
    OwedSiblingWelcome, OwedSiblingWelcomePeek, SiblingWelcomeResendOutcome, WelcomeDeliveryIndex,
    WelcomeWithdrawal,
};
pub use cgka_engine::group_lifecycle::{FoundingInlineMeasurement, PreparedFoundingCreate};
pub use cgka_engine::ratchet_tree_custody::{
    RatchetTreeCustody, RatchetTreeCustodyReconcileSummary,
};
pub type SessionRatchetTreeCustody<'a> = RatchetTreeCustody<'a, SqliteAccountStorage>;
pub type SessionPreparedFoundingCreate = PreparedFoundingCreate<SqliteAccountStorage>;
pub use cgka_engine::reinit::{
    PreparedReInitPhase2, ReInitPhase2DeliveryMeasurement, ReInitPhase2InlineMeasurement,
};
pub type SessionPreparedReInitPhase2 = PreparedReInitPhase2<SqliteAccountStorage>;

/// Size check and per-recipient NIP-13 PoW targets for sealing founding Welcomes.
pub(crate) struct FoundingWelcomeOptions<'a> {
    pub(crate) size_check: Option<&'a dyn cgka_traits::WelcomeSizeCheck>,
    pub(crate) pow_targets: &'a HashMap<MemberId, u8>,
}
pub use cgka_engine::feature_registry::FeatureRegistry;
pub use cgka_engine::group_authority::{CanonicalGroupMembership, GroupAuthoritySnapshot};
pub use cgka_engine::key_package::{
    KeyPackageRequirements, durably_owned_key_packages, key_package_metadata,
    private_key_package_metadata,
};
pub use cgka_engine::private_key_packages::{
    KIND_PRIVATE_KEY_PACKAGE_HAND_OFF, KIND_PRIVATE_KEY_PACKAGE_REQUEST, KIND_SIBLING_WELCOME,
    MAX_HAND_OFF_KEY_PACKAGES, MAX_HAND_OFF_RAW_BYTES, MAX_PRIVATE_KEY_PACKAGE_WANT,
    PRIVATE_KEY_PACKAGE_STOCK_LOW, PRIVATE_KEY_PACKAGE_STOCK_TARGET, PrivateKeyPackageHandOff,
    PrivateKeyPackageRequest, SiblingWelcome, hand_off_encoded_len, partition_hand_off_batches,
    private_key_package_ciphersuite_id, private_key_package_stock,
    private_key_package_stock_for_ciphersuite, validate_received_private_key_package,
};

/// Validate a private KeyPackage handed over inside a device group under that
/// device group's active MLS ciphersuite `device_group_ciphersuite`.
pub fn validate_received_private_key_package_for_ciphersuite(
    key_package: &KeyPackage,
    account: &cgka_traits::MemberId,
    roster: &cgka_traits::app_components::DeviceRosterV1,
    from: &cgka_traits::app_components::DeviceSlotId,
    now: u64,
    device_group_ciphersuite: u16,
) -> Result<KeyPackageMetadata, EngineError> {
    let suite = cgka_engine::engine::validate_configured_ciphersuite(device_group_ciphersuite)?;
    cgka_engine::private_key_packages::validate_received_private_key_package_for_ciphersuite(
        key_package,
        account,
        roster,
        from,
        now,
        suite,
    )
}
pub use cgka_engine::recovery_key::{RECOVERY_V1_ENTROPY_LEN, RECOVERY_V2_ENTROPY_LEN};
pub use cgka_engine::sibling_recovery::{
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
pub use cgka_engine::{
    CanonicalPushLeafV2, GroupPushV2Context, PushRecordV2VerificationInput, RatchetTreeBlobError,
    RatchetTreeBlobKey, RatchetTreeFetchInspection, SignedPushRecordV2, VerifiedPushRecordV2,
    decrypt_and_verify_ratchet_tree_blob, encrypt_ratchet_tree_blob, padded_len,
};
use cgka_engine::{Engine, EngineBuilder, ReInitAccountProofTransition, RollbackPass};
use cgka_traits::app_components::{
    AppComponentId, AppComponentSet, DeviceRosterV1, DeviceSlotId, DeviceTagClaim,
    default_group_components,
};
use cgka_traits::engine::{
    CgkaEngine, CreateGroupOptions, CreateGroupRequest, EpochPin, GroupEvent,
    GroupHydrationQuarantineReason, KeyPackage, OutboundWelcome, SealedWelcome, SendIntent,
    SendResult, SupersededIntentReport,
};
use cgka_traits::engine_state::PendingStateRef;
use cgka_traits::error::{AccountDevicesActivationRefusal, EngineError, PeelerError};
use cgka_traits::group::{Group, Member, ProtocolProfile};
use cgka_traits::ingest::IngestOutcome;
use cgka_traits::maintenance::{
    DurableGroupEvolution, DurableTransportFanout, EntropySource, GroupMaintenanceState,
    KeyPackageLifecycleState, MaintenanceObligation, PeriodicMaintenancePolicy,
    TransportFanoutSchedule, TransportFanoutTarget, WallClock,
};
pub(crate) use cgka_traits::message::WelcomeExpiry;
use cgka_traits::peeler::{InboxSealer, TransportPeeler};
#[cfg(any(test, feature = "test-support"))]
use cgka_traits::ratchet_tree_reference::RatchetTreeCustodyPolicy;
use cgka_traits::ratchet_tree_reference::{OutboundRatchetTreeBlobState, OutboundRatchetTreeMode};
use cgka_traits::storage::{
    DeviceGroupWelcomeExpectation, MaintenanceStorage, MessageStorage, OutboundFanoutStorage,
    RosterTagKey, StorageError,
};
use cgka_traits::transport::{Timestamp, TransportMessage};
use cgka_traits::types::{EpochId, GroupId, MemberId, MessageId};
use cgka_traits::welcome::SiblingWelcomeJoin;
use cgka_traits::{
    OutboundFanout, SecretBytes, TransportDelivery, TransportDeliveryPlane, TransportDeliverySource,
};
use marmot_forensics::{
    AuditEventContext, AuditEventKind, AuditRecord, AuditTransportContext, AuditTransportWire,
    ForensicRecorder, SharedRecorder,
};
#[cfg(any(test, feature = "test-support"))]
use storage_sqlite::MessageFormatPromotionProgress;
use storage_sqlite::{SqlCipherKey, SqliteAccountStorage, SqliteStorageOptions};

mod device_group_moves;

const TRACE_TARGET: &str = "marmot_session::session";
const MAINTENANCE_SEAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

enum FoundingSeal {
    Create,
    Maintenance,
}

pub type SessionResult<T> = Result<T, SessionError>;

/// Session-level outcome of staging a `kind 479` sibling recovery `Grant` commit.
#[derive(Debug)]
pub(crate) enum SessionSiblingRecoveryStageOutcome {
    Staged(Box<SessionEffects>),
    AlreadyConverged,
    CorroborationLost,
    Ineligible(SiblingRecoveryIneligibleReason),
}

/// Why a Welcome is not published (see `welcome_hold`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum WelcomeHold {
    /// Withdrawn, or retired with its rolled-back commit: never published
    /// again, and nothing is owed.
    Withdrawn,
    /// Staged with its unconfirmed invite commit: held until the commit
    /// confirms and promotes it (mdk#2726).
    AwaitsCommit,
    /// A device link's Welcome whose new device stopped waiting for it: never
    /// published again, and nothing is owed (mdk#2628 D40).
    Expired,
}

pub(super) type DetachedWelcomeHolds =
    Arc<std::sync::Mutex<HashMap<MessageId, Option<WelcomeHold>>>>;

/// A session failure. Every one is an engine error, so callers classify it by
/// what it is rather than by the layer that met it.
#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error(transparent)]
    Engine(#[from] EngineError),
}

/// A storage failure the session meets itself, such as opening the database,
/// is the engine's storage failure of the same kind (mdk#2602).
impl From<StorageError> for SessionError {
    fn from(error: StorageError) -> Self {
        Self::Engine(EngineError::Storage(error))
    }
}

impl SessionError {
    /// The engine error this session failure is.
    #[must_use]
    pub fn as_engine_error(&self) -> &EngineError {
        match self {
            SessionError::Engine(e) => e,
        }
    }

    /// Whether backend contention or unsettled group recovery makes this
    /// failure transient. The account layer uses this for retry-safe
    /// `confirm_published` retries rather than surfacing a lock blip as fatal.
    #[must_use]
    pub fn is_transient(&self) -> bool {
        self.as_engine_error().is_transient()
    }
}

pub struct SessionConfig {
    storage: SessionStorage,
    identity: Vec<u8>,
    peeler: Box<dyn TransportPeeler>,
    sealer: Arc<dyn InboxSealer>,
    account_identity_proof_signer: Option<Arc<dyn AccountIdentityProofSigner>>,
    account_identity_proof_v3_signer: Option<Arc<dyn AccountIdentityProofV3Signer>>,
    feature_registry: FeatureRegistry,
    supported_app_components: AppComponentSet,
    supported_ciphersuites: Vec<u16>,
    protocol_profile: ProtocolProfile,
    allow_legacy_compatibility_profile: bool,
    storage_options: SqliteStorageOptions,
    convergence_policy: CanonicalizationPolicy,
    #[cfg(feature = "test-support")]
    convergence_clock: Option<Arc<dyn cgka_engine::convergence_clock::ConvergenceClock>>,
    recorder: Option<Box<dyn ForensicRecorder>>,
    maintenance_sources: Option<(Arc<dyn WallClock>, Arc<dyn EntropySource>)>,
    defer_group_hydration: bool,
    welcome_author_block_checker: Option<Arc<dyn cgka_traits::peeler::WelcomeAuthorBlockChecker>>,
}

/// Where [`AccountDeviceSession::open`] gets its database connection.
enum SessionStorage {
    /// Open this database with [`SessionConfig::storage_options`].
    Path { path: PathBuf, key: SqlCipherKey },
    /// A connection the host opened, and how long that took; see
    /// [`SessionConfig::with_storage`].
    Open {
        storage: SqliteAccountStorage,
        opened_in: std::time::Duration,
    },
}

impl SessionConfig {
    pub fn new(
        database_path: impl Into<PathBuf>,
        database_key: SqlCipherKey,
        identity: Vec<u8>,
        peeler: Box<dyn TransportPeeler>,
        sealer: Arc<dyn InboxSealer>,
    ) -> Self {
        Self::with_session_storage(
            SessionStorage::Path {
                path: database_path.into(),
                key: database_key,
            },
            identity,
            peeler,
            sealer,
        )
    }

    /// Run the session on a connection the host has already opened, instead
    /// of opening one from a path.
    ///
    /// A host that must close every connection at a known instant, such as an
    /// iOS app before suspension, opens `storage` under its own admission and
    /// keeps its [`SqliteAccountStorage::closer`]. `opened_in` is how long
    /// that open took; [`SessionOpenTimings`] counts it so open telemetry
    /// still covers the storage open. [`Self::storage_options`] does not
    /// apply; the host chose the options when it opened `storage`.
    pub fn with_storage(
        storage: SqliteAccountStorage,
        opened_in: std::time::Duration,
        identity: Vec<u8>,
        peeler: Box<dyn TransportPeeler>,
        sealer: Arc<dyn InboxSealer>,
    ) -> Self {
        Self::with_session_storage(
            SessionStorage::Open { storage, opened_in },
            identity,
            peeler,
            sealer,
        )
    }

    fn with_session_storage(
        storage: SessionStorage,
        identity: Vec<u8>,
        peeler: Box<dyn TransportPeeler>,
        sealer: Arc<dyn InboxSealer>,
    ) -> Self {
        Self {
            storage,
            identity,
            peeler,
            sealer,
            account_identity_proof_signer: None,
            account_identity_proof_v3_signer: None,
            feature_registry: FeatureRegistry::new(),
            supported_app_components: AppComponentSet::new(default_group_components()),
            supported_ciphersuites: Vec::new(),
            protocol_profile: ProtocolProfile::Current,
            allow_legacy_compatibility_profile: false,
            storage_options: SqliteStorageOptions::default(),
            convergence_policy: CanonicalizationPolicy::default(),
            #[cfg(feature = "test-support")]
            convergence_clock: None,
            recorder: None,
            maintenance_sources: None,
            defer_group_hydration: false,
            welcome_author_block_checker: None,
        }
    }

    /// Open with the cheap seed pass only (mdk#1161): every stored group is
    /// listed but gated `GroupNotHydrated` until the caller drives per-group
    /// hydration (the runtime's `hydrate_next_groups` /
    /// `ensure_group_hydrated`) or a send/ingest
    /// promotes a group on demand. Default is the eager open, which fully
    /// hydrates (or quarantines) every group before returning — embedders
    /// without a background pipeline should keep the default.
    pub fn defer_group_hydration(mut self) -> Self {
        self.defer_group_hydration = true;
        self
    }

    /// Install a forensic audit-log recorder. The session wraps it in the
    /// account-device's [`SharedRecorder`]. Without this call the handle
    /// starts disabled.
    pub fn recorder(mut self, recorder: Box<dyn ForensicRecorder>) -> Self {
        self.recorder = Some(recorder);
        self
    }

    pub fn feature_registry(mut self, registry: FeatureRegistry) -> Self {
        self.feature_registry = registry;
        self
    }

    pub fn account_identity_proof_signer(
        mut self,
        signer: Arc<dyn AccountIdentityProofSigner>,
    ) -> Self {
        self.account_identity_proof_signer = Some(signer);
        self
    }

    pub fn account_identity_proof_v3_signer(
        mut self,
        signer: Arc<dyn AccountIdentityProofV3Signer>,
    ) -> Self {
        self.account_identity_proof_v3_signer = Some(signer);
        self
    }

    pub fn supported_app_components(
        mut self,
        components: impl IntoIterator<Item = AppComponentId>,
    ) -> Self {
        self.supported_app_components = AppComponentSet::new(components);
        self
    }

    /// Configure the MLS ciphersuite ids advertised and published by this session.
    ///
    /// Empty (the default) uses the baseline primary ciphersuite (`0x0001`).
    pub fn supported_ciphersuites(mut self, suites: impl IntoIterator<Item = u16>) -> Self {
        self.supported_ciphersuites = suites.into_iter().collect();
        self
    }

    /// Select the profile emitted by fresh KeyPackages and newly created
    /// groups. Defaults to current. Existing groups keep their persisted
    /// profile. Passing legacy is rejected when the session opens; only the
    /// explicitly named compatibility-fixture seam can open it.
    pub fn protocol_profile(mut self, protocol_profile: ProtocolProfile) -> Self {
        self.protocol_profile = protocol_profile;
        self.allow_legacy_compatibility_profile = false;
        self
    }

    /// Open a legacy-profile session only to build compatibility fixtures.
    /// This surface is absent from release builds.
    #[cfg(debug_assertions)]
    pub fn legacy_compatibility_profile(mut self) -> Self {
        self.protocol_profile = ProtocolProfile::Legacy;
        self.allow_legacy_compatibility_profile = true;
        self
    }

    /// Options for the connection the session opens. No effect on a session
    /// built with [`Self::with_storage`].
    pub fn storage_options(mut self, options: SqliteStorageOptions) -> Self {
        self.storage_options = options;
        self
    }

    /// Set the session convergence policy.
    ///
    /// Production hosts MUST leave the default (pinned v1). Non-baseline values
    /// are accepted only by explicit `test-policy-overrides` harness builds.
    pub fn convergence_policy(mut self, policy: CanonicalizationPolicy) -> Self {
        self.convergence_policy = policy;
        self
    }

    /// Control the engine clock without changing the pinned policy.
    #[cfg(feature = "test-support")]
    pub fn convergence_clock_for_test(
        mut self,
        clock: Arc<dyn cgka_engine::convergence_clock::ConvergenceClock>,
    ) -> Self {
        self.convergence_clock = Some(clock);
        self
    }

    pub fn maintenance_sources(
        mut self,
        wall_clock: Arc<dyn WallClock>,
        entropy: Arc<dyn EntropySource>,
    ) -> Self {
        self.maintenance_sources = Some((wall_clock, entropy));
        self
    }

    pub(crate) fn maintenance_sources_pair(
        &self,
    ) -> Option<(Arc<dyn WallClock>, Arc<dyn EntropySource>)> {
        self.maintenance_sources.clone()
    }

    pub fn welcome_author_block_checker(
        mut self,
        checker: Arc<dyn cgka_traits::peeler::WelcomeAuthorBlockChecker>,
    ) -> Self {
        self.welcome_author_block_checker = Some(checker);
        self
    }
}

pub struct AccountDeviceSession {
    pub(super) engine: Engine<SqliteAccountStorage>,
    /// A clone of the engine's connection. The account records live here,
    /// not behind engine forwards; a group-scoped one asks
    /// [`Engine::check_group_live`] first, so only the engine decides
    /// whether a group is live (mdk#2602).
    pub(super) storage: SqliteAccountStorage,
    /// Seals and unseals the account inbox with the account signer. The
    /// engine never calls it.
    pub(super) sealer: Arc<dyn InboxSealer>,
    founding_welcome_clock: Arc<dyn WallClock>,
    founding_welcomes_unfinished: bool,
    /// The last sealing pass held an external-tree Welcome whose Commit is
    /// not selected now.
    tree_welcomes_await_commit: bool,
    hydration_cursor: HydrationCursor,
    #[cfg(feature = "test-support")]
    fail_next_founding_welcome_ref_lookup: bool,
    #[cfg(feature = "test-support")]
    forget_engine_window: Option<(std::time::Instant, std::time::Instant, bool)>,
    maintenance_key_package_read: Arc<std::sync::Mutex<Option<KeyPackagePassRead>>>,
    pub(super) detached_welcome_publishes: HashSet<MessageId>,
    pub(super) detached_welcome_holds: DetachedWelcomeHolds,
    pub(super) welcome_selection: Arc<futures::lock::Mutex<()>>,
    /// The audit log's one recorder. The engine holds a clone from build, and
    /// the runtime and the app take their own from [`Self::audit_recorder`].
    audit: SharedRecorder,
    open_timings: SessionOpenTimings,
    /// Opt-in for callers guaranteed to execute on a spawned multi-thread Tokio
    /// worker task (never inside a `LocalSet`): moves synchronous engine ingest
    /// and convergence turns off the async worker via `block_in_place`.
    block_in_place_on_multi_thread: bool,
}

#[derive(Default)]
struct KeyPackagePassRead {
    lifecycles: Option<(u64, BTreeMap<u16, KeyPackageLifecycleState>)>,
}

/// The pass owns its cache, so errors and cancellation cannot lend a stale
/// snapshot to later calls. A committed write invalidates conservatively,
/// including writes by engine transactions and independent storage handles.
pub(super) struct MaintenanceReadScope(Arc<std::sync::Mutex<Option<KeyPackagePassRead>>>);

impl Drop for MaintenanceReadScope {
    fn drop(&mut self) {
        *self.0.lock().unwrap_or_else(|error| error.into_inner()) = None;
    }
}

/// A session lent for one read: a group's live authority alongside the
/// session's own store, in one snapshot. It reaches nothing else, so code a
/// host hands it to cannot skip the runtime that owns the session (mdk#2602).
#[derive(Clone, Copy)]
pub struct GroupAuthorityView<'a> {
    session: &'a AccountDeviceSession,
}

impl GroupAuthorityView<'_> {
    /// Compose host-owned persisted reads with compact live authority using
    /// the session's exact store and one deferred snapshot. The callback is
    /// synchronous/read-only; it must not access a different account store or
    /// use a startup/recovery copy of engine facts. No engine hydration runs.
    pub fn with_group_authority_snapshot<T, E>(
        &self,
        group_id: &GroupId,
        read: impl FnOnce(
            &SqliteAccountStorage,
            cgka_engine::group_authority::GroupAuthoritySnapshot,
        ) -> Result<T, E>,
    ) -> Result<T, E>
    where
        E: From<cgka_traits::StorageError> + From<SessionError>,
    {
        self.session.with_group_authority_snapshot(group_id, read)
    }
}

/// A session seeds only at open. Its pending set can shrink between turns
/// through foreground hydration, quarantine or forget.
#[derive(Default)]
struct HydrationCursor {
    consumed: Vec<GroupId>,
    fallback: std::vec::IntoIter<GroupId>,
}

/// Aggregate progress of one background hydration batch (mdk#1161).
/// Counts only — no identifiers — so it can feed telemetry directly.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HydrationProgress {
    /// Groups promoted to live by this batch.
    pub hydrated: usize,
    /// Groups whose hydration failed and moved to the quarantine surface.
    pub quarantined: usize,
    /// Groups still awaiting hydration after this batch.
    pub remaining: usize,
}

/// Privacy-safe stage timings captured while the session opens.
///
/// Durations and aggregate counts only — no account, group, or key identifiers
/// — so callers can feed them straight into fixed-bucket telemetry (mdk#1161).
/// `total` covers the whole `open` call; the stage fields attribute its
/// dominant contributors: SQLCipher storage open, engine construction
/// (including strict-cutover key-package retirement), and stored-group
/// hydration.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SessionOpenTimings {
    /// Wall-clock duration of the whole `open` call.
    pub total: std::time::Duration,
    /// SQLCipher database open, keying, and migration time.
    pub storage_open: std::time::Duration,
    /// Engine construction, including local key-package retirement.
    pub engine_build: std::time::Duration,
    /// Stored-group enumeration and hydration time.
    pub group_hydration: std::time::Duration,
    /// Stored groups quarantined during hydration (in-memory count; the live
    /// count is deliberately absent — deriving it would re-list storage on
    /// the open critical path).
    pub groups_quarantined: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionEffects {
    pub events: Vec<GroupEvent>,
    pub publish: Vec<PublishWork>,
    pub queued: Vec<QueuedIntentRef>,
    pub pending_convergence: Vec<GroupId>,
}

impl SessionEffects {
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
            && self.publish.is_empty()
            && self.queued.is_empty()
            && self.pending_convergence.is_empty()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublishWork {
    ApplicationMessage {
        msg: TransportMessage,
        queued_intent: Option<QueuedIntentRef>,
        group_id: GroupId,
        app_event_id: String,
        source_epoch: EpochId,
        retention: cgka_traits::app_event::AppMessageRetentionDecision,
        authority: Option<cgka_traits::app_event::AppMessageAuthority>,
        gives_way: bool,
    },
    Proposal {
        msg: TransportMessage,
    },
    GroupEvolution {
        msg: TransportMessage,
        /// Sealed and bound by the runtime before the Commit's first fanout.
        welcomes: Vec<OutboundWelcome>,
        pending: PendingStateRef,
    },
    GroupCreated {
        welcomes: Vec<OutboundWelcome>,
        pending: PendingStateRef,
    },
    /// Founding Welcomes, sealed and bound before the effects leave the
    /// session. Only those that sealed are listed: one whose seal failed stays
    /// owed and unsealed, and maintenance seals and sends it later, so this is
    /// not a complete list of the founding recipients.
    FoundingGroupCreated {
        welcomes: Vec<TransportMessage>,
    },
    AutoPublish {
        msg: TransportMessage,
        pending: PendingStateRef,
        /// Automatic work owns its Welcomes through its own commit ACK.
        welcomes: Vec<OutboundWelcome>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueuedIntentRef {
    pub group_id: GroupId,
    pub intent_id: MessageId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateGroupEffects {
    pub group_id: GroupId,
    pub effects: SessionEffects,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RejoinRatchetTreeResolution {
    Inline,
    Ready(Vec<u8>),
    HoldPending,
    Retire,
    RejectDeliveryOnly,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IngestEffects {
    pub outcome: IngestOutcome,
    /// The engine kept no durable trace of this delivery's transport object, so
    /// relay redelivery is the only path back to it. A caller holding its own
    /// dedup index must not record the object as seen. See
    /// `Engine::last_ingest_left_object_unpersisted` for why this cannot be
    /// derived from `outcome`.
    pub left_object_unpersisted: bool,
    pub effects: SessionEffects,
    /// Groups for which an authenticated standalone proposal was accepted.
    /// Commits are represented by `GroupEvent::EpochChanged`.
    pub valid_proposal_groups: Vec<GroupId>,
    /// Unsealed external-tree Welcome deferred by [`AccountDeviceSession::ingest_delivery`]
    /// so the caller can perform pre-fetch inspection and bounded off-worker
    /// Blossom fetch without marking wrappers or consuming KeyPackages.
    pub deferred_ratchet_tree_welcome: Option<cgka_traits::ingest::PeeledMessage>,
}

impl IngestEffects {
    fn unpersisted(
        outcome: IngestOutcome,
        deferred_ratchet_tree_welcome: Option<cgka_traits::ingest::PeeledMessage>,
    ) -> Self {
        Self {
            outcome,
            left_object_unpersisted: true,
            effects: SessionEffects {
                events: Vec::new(),
                publish: Vec::new(),
                queued: Vec::new(),
                pending_convergence: Vec::new(),
            },
            valid_proposal_groups: Vec::new(),
            deferred_ratchet_tree_welcome,
        }
    }
}

impl AccountDeviceSession {
    pub fn open(config: SessionConfig) -> SessionResult<Self> {
        if config.protocol_profile == ProtocolProfile::Legacy
            && !config.allow_legacy_compatibility_profile
        {
            return Err(EngineError::Other(
                "strict cutover forbids opening a legacy-profile session".into(),
            )
            .into());
        }
        // Fail closed before opening storage or hydrating: a rejected release
        // policy must not retire key packages or mutate durable group state
        // (mdk#970 / PR review). Session construction always uses the default
        // MLS past-epoch window, so validate against that same horizon here.
        config
            .convergence_policy
            .ensure_acceptable(cgka_engine::DEFAULT_MAX_PAST_EPOCHS)
            .map_err(|e| EngineError::Other(format!("convergence policy: {e}")))?;
        for &suite_id in &config.supported_ciphersuites {
            cgka_engine::engine::validate_configured_ciphersuite(suite_id)?;
        }
        tracing::debug!(
            target: TRACE_TARGET,
            method = "open",
            "opening account device session"
        );
        let opened_at = std::time::Instant::now();
        // Time the host spent opening a connection it handed over, before
        // this call started.
        let (storage, host_storage_open) = match config.storage {
            SessionStorage::Path { path, key } => (
                SqliteAccountStorage::open_encrypted_with_options(
                    path,
                    &key,
                    config.storage_options,
                )?,
                std::time::Duration::ZERO,
            ),
            SessionStorage::Open { storage, opened_in } => (storage, opened_in),
        };
        // Keep a clone of the same closeable connection for the account
        // records and storage-only maintenance the layers above need, so the
        // generic engine API does not widen for them. The engine and this
        // handle share one underlying connection and terminal close state.
        let maintenance_storage = storage.clone();
        let storage_open = opened_at.elapsed() + host_storage_open;
        let build_started = std::time::Instant::now();
        let mut builder = EngineBuilder::new(storage)
            .identity(config.identity)
            .feature_registry(config.feature_registry)
            .supported_app_components(config.supported_app_components.ids)
            .protocol_profile(config.protocol_profile);
        builder = builder.account_identity_proof_signer(
            config.account_identity_proof_signer.ok_or_else(|| {
                EngineError::Other("account identity proof signer is required".into())
            })?,
        );
        if let Some(v3_signer) = config.account_identity_proof_v3_signer {
            builder = builder.account_identity_proof_v3_signer(v3_signer);
        }
        if !config.supported_ciphersuites.is_empty() {
            builder = builder.supported_ciphersuite_ids(config.supported_ciphersuites);
        }
        if let Some(checker) = config.welcome_author_block_checker {
            builder = builder.welcome_author_block_checker(checker);
        }
        #[cfg(debug_assertions)]
        let builder = if config.allow_legacy_compatibility_profile {
            builder.legacy_compatibility_profile()
        } else {
            builder
        };
        #[cfg(not(debug_assertions))]
        let builder = {
            if config.allow_legacy_compatibility_profile {
                return Err(EngineError::Other(
                    "strict cutover forbids opening a legacy-profile session".into(),
                )
                .into());
            }
            builder
        };
        let mut builder = builder.peeler(config.peeler);
        let mut founding_welcome_clock: Arc<dyn WallClock> = Arc::new(cgka_traits::SystemWallClock);
        if let Some((wall_clock, entropy)) = config.maintenance_sources {
            founding_welcome_clock = wall_clock.clone();
            builder = builder.maintenance_sources(wall_clock, entropy);
        }
        #[cfg(feature = "test-support")]
        if let Some(clock) = config.convergence_clock {
            builder = builder.convergence_clock(clock);
        }
        let audit = config
            .recorder
            .map_or_else(SharedRecorder::disabled, SharedRecorder::new);
        builder = builder.recorder(Box::new(audit.clone()));
        let mut engine = builder.build()?;
        if config.protocol_profile == ProtocolProfile::Current {
            let retirement = engine.retire_non_current_key_packages()?;
            tracing::info!(
                target: TRACE_TARGET,
                method = "open",
                legacy_key_packages_retired = retirement.legacy_retired,
                invalid_key_packages_retired = retirement.invalid_retired,
                current_key_packages_retained = retirement.current_retained,
                "completed strict-cutover local key package retirement"
            );
        }
        let engine_build = build_started.elapsed();
        let hydration_started = std::time::Instant::now();
        if config.defer_group_hydration {
            engine.hydrate_stable_groups_from_storage()?;
        } else {
            engine.hydrate_all_stored_groups()?;
        }
        let group_hydration = hydration_started.elapsed();
        engine
            .set_convergence_policy(config.convergence_policy)
            .map_err(|e| EngineError::Other(format!("convergence policy: {e}")))?;
        let health = audit.health_snapshot();
        audit.record(AuditRecord::new(
            None,
            AuditEventKind::RecorderHealth {
                serialization_failures: health.serialization_failures,
                write_failures: health.write_failures,
                flush_failures: health.flush_failures,
            },
        ));
        // In-memory count only: telemetry bookkeeping must neither re-list
        // storage on the open critical path nor add a failure mode after
        // hydration already succeeded.
        let open_timings = SessionOpenTimings {
            total: opened_at.elapsed() + host_storage_open,
            storage_open,
            engine_build,
            group_hydration,
            groups_quarantined: engine.quarantined_groups().len() as u64,
        };
        tracing::debug!(
            target: TRACE_TARGET,
            method = "open",
            total_ms = open_timings.total.as_millis() as u64,
            storage_open_ms = open_timings.storage_open.as_millis() as u64,
            engine_build_ms = open_timings.engine_build.as_millis() as u64,
            group_hydration_ms = open_timings.group_hydration.as_millis() as u64,
            groups_quarantined = open_timings.groups_quarantined,
            "account device session opened"
        );
        Ok(Self {
            engine,
            storage: maintenance_storage,
            sealer: config.sealer,
            founding_welcome_clock,
            founding_welcomes_unfinished: true,
            tree_welcomes_await_commit: false,
            hydration_cursor: HydrationCursor::default(),
            #[cfg(feature = "test-support")]
            fail_next_founding_welcome_ref_lookup: false,
            #[cfg(feature = "test-support")]
            forget_engine_window: None,
            maintenance_key_package_read: Arc::new(std::sync::Mutex::new(None)),
            detached_welcome_publishes: HashSet::new(),
            detached_welcome_holds: Arc::new(std::sync::Mutex::new(HashMap::new())),
            welcome_selection: Arc::new(futures::lock::Mutex::new(())),
            audit,
            open_timings,
            block_in_place_on_multi_thread: false,
        })
    }

    /// Opt in to `tokio::task::block_in_place` for synchronous engine turns on
    /// multi-thread Tokio workers. Callers must only enable this when every
    /// async call on this session runs on a spawned multi-thread worker task
    /// (never inside a `tokio::task::LocalSet`).
    pub fn set_block_in_place_on_multi_thread(&mut self, enabled: bool) {
        self.block_in_place_on_multi_thread = enabled;
    }

    pub fn block_in_place_on_multi_thread(&self) -> bool {
        self.block_in_place_on_multi_thread
    }

    /// Stage timings captured by [`Self::open`]; durations and aggregate
    /// counts only, safe for fixed-bucket telemetry.
    pub fn open_timings(&self) -> &SessionOpenTimings {
        &self.open_timings
    }

    /// Promote one bounded batch of legacy message rows after session
    /// readiness.
    ///
    /// This is deliberately an explicit host-scheduled step rather than part
    /// of [`Self::open`]: migration 47 preserves legacy rows so a large
    /// account's payload decoding does not extend the account-open critical
    /// path. The result contains aggregate counts only.
    #[cfg(any(test, feature = "test-support"))]
    pub fn promote_legacy_message_rows(
        &self,
        limit: usize,
    ) -> SessionResult<MessageFormatPromotionProgress> {
        Ok(self.storage.promote_legacy_message_rows(limit)?)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub async fn fresh_key_package(&mut self) -> Result<KeyPackage, EngineError> {
        tracing::debug!(
            target: TRACE_TARGET,
            method = "fresh_key_package",
            "creating fresh key package"
        );
        let key_package = self.engine.fresh_key_package()?;
        tracing::debug!(
            target: TRACE_TARGET,
            method = "fresh_key_package",
            "fresh key package created"
        );
        Ok(key_package)
    }

    #[cfg(feature = "test-support")]
    pub fn fresh_key_package_for_ciphersuite(
        &mut self,
        ciphersuite: u16,
    ) -> Result<KeyPackage, EngineError> {
        let suite = cgka_engine::engine::validate_configured_ciphersuite(ciphersuite)?;
        self.engine.fresh_key_package_for_ciphersuite(suite)
    }

    pub fn durably_owned_key_packages(&self) -> SessionResult<Vec<KeyPackage>> {
        Ok(self.engine.durably_owned_key_packages()?)
    }

    /// [`Self::durably_owned_key_packages`] with how long the list holds while
    /// nothing writes (mdk#3273).
    pub fn durably_owned_key_packages_with_validity(
        &self,
    ) -> SessionResult<cgka_engine::key_package::OwnedKeyPackages> {
        Ok(self.engine.durably_owned_key_packages_with_validity()?)
    }

    pub fn key_package_metadata(
        &self,
        key_package: &KeyPackage,
    ) -> Result<cgka_engine::KeyPackageMetadata, EngineError> {
        cgka_engine::key_package_metadata(key_package)
    }

    pub(super) fn maintenance_read_scope(&self) -> MaintenanceReadScope {
        *self
            .maintenance_key_package_read
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Some(KeyPackagePassRead::default());
        MaintenanceReadScope(self.maintenance_key_package_read.clone())
    }

    pub fn supported_ciphersuite_ids(&self) -> Vec<u16> {
        self.engine.supported_ciphersuite_ids()
    }

    pub fn secondary_ciphersuite_ids(&self) -> Vec<u16> {
        self.engine
            .supported_ciphersuite_ids()
            .into_iter()
            .filter(|cs| *cs != cgka_traits::DEFAULT_CIPHERSUITE_ID)
            .collect()
    }

    pub fn key_package_lifecycles(&self) -> SessionResult<BTreeMap<u16, KeyPackageLifecycleState>> {
        let mut pass = self
            .maintenance_key_package_read
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let Some(pass) = pass.as_mut() else {
            drop(pass);
            return Ok(self
                .storage
                .list_key_package_lifecycles()?
                .into_iter()
                .collect());
        };
        let generation = self.storage.write_count();
        if let Some((loaded_at, lifecycles)) = &pass.lifecycles
            && *loaded_at == generation
        {
            return Ok(lifecycles.clone());
        }
        let lifecycles: BTreeMap<u16, KeyPackageLifecycleState> = self
            .storage
            .list_key_package_lifecycles()?
            .into_iter()
            .collect();
        pass.lifecycles = Some((generation, lifecycles.clone()));
        Ok(lifecycles)
    }

    pub fn key_package_lifecycle_for(
        &self,
        ciphersuite: u16,
    ) -> SessionResult<Option<KeyPackageLifecycleState>> {
        let in_pass = self
            .maintenance_key_package_read
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .is_some();
        if in_pass {
            return Ok(self.key_package_lifecycles()?.remove(&ciphersuite));
        }
        Ok(self.storage.key_package_lifecycle(ciphersuite)?)
    }

    pub fn key_package_lifecycle(&self) -> SessionResult<Option<KeyPackageLifecycleState>> {
        self.key_package_lifecycle_for(cgka_traits::DEFAULT_CIPHERSUITE_ID)
    }

    pub fn put_key_package_lifecycle_for(
        &self,
        ciphersuite: u16,
        state: &KeyPackageLifecycleState,
    ) -> SessionResult<()> {
        Ok(self.storage.put_key_package_lifecycle(ciphersuite, state)?)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn put_key_package_lifecycle(&self, state: &KeyPackageLifecycleState) -> SessionResult<()> {
        self.put_key_package_lifecycle_for(cgka_traits::DEFAULT_CIPHERSUITE_ID, state)
    }

    pub fn stage_key_package_replacement_for(
        &mut self,
        ciphersuite: u16,
        state: &mut KeyPackageLifecycleState,
        authored_created_at: cgka_traits::Timestamp,
        refresh_after_secs: u64,
        targets: Vec<TransportFanoutTarget>,
    ) -> SessionResult<KeyPackage> {
        Ok(self
            .engine
            .stage_key_package_replacement_for_ciphersuite_id(
                state,
                authored_created_at,
                refresh_after_secs,
                targets,
                ciphersuite,
            )?)
    }

    pub fn key_package_advertises_current_capabilities_for(
        &self,
        ciphersuite: u16,
        key_package: &KeyPackage,
    ) -> SessionResult<bool> {
        Ok(self
            .engine
            .key_package_advertises_current_capabilities_for_ciphersuite_id(
                key_package,
                ciphersuite,
            )?)
    }

    pub fn promote_key_package_lifecycle_for(
        &mut self,
        ciphersuite: u16,
        retired: &[KeyPackage],
        state: &KeyPackageLifecycleState,
    ) -> SessionResult<()> {
        Ok(self
            .engine
            .promote_key_package_lifecycle_for_ciphersuite_id(retired, state, ciphersuite)?)
    }

    pub fn retire_key_package_lifecycle_material(
        &mut self,
        ciphersuite: u16,
        retired: &[(Option<Vec<u8>>, KeyPackage)],
        state: &KeyPackageLifecycleState,
    ) -> SessionResult<()> {
        Ok(self
            .engine
            .retire_key_package_lifecycle_material(retired, state, ciphersuite)?)
    }

    pub fn group_maintenance(
        &self,
        group_id: &GroupId,
    ) -> SessionResult<Option<GroupMaintenanceState>> {
        self.engine.check_group_live(group_id)?;
        Ok(self.storage.group_maintenance(group_id)?)
    }

    pub fn put_group_maintenance(&self, state: &GroupMaintenanceState) -> SessionResult<()> {
        self.engine.check_group_live(&state.group_id)?;
        Ok(self.storage.put_group_maintenance(state)?)
    }

    pub fn put_maintenance_obligation(&self, record: &MaintenanceObligation) -> SessionResult<()> {
        Ok(self.storage.put_maintenance_obligation(record)?)
    }

    pub fn maintenance_obligation(
        &self,
        id: &MessageId,
    ) -> SessionResult<Option<MaintenanceObligation>> {
        Ok(self.storage.maintenance_obligation(id)?)
    }

    pub fn maintenance_obligations(&self) -> SessionResult<Vec<MaintenanceObligation>> {
        Ok(self.storage.list_maintenance_obligations()?)
    }

    pub(crate) fn owed_post_join_group_ids(&self) -> SessionResult<Vec<GroupId>> {
        Ok(self.storage.list_owed_post_join_group_ids()?)
    }

    pub(crate) fn group_has_owed_post_join(&self, group_id: &GroupId) -> SessionResult<bool> {
        self.engine.check_group_live(group_id)?;
        Ok(self.storage.group_has_owed_post_join(group_id)?)
    }

    pub fn maintenance_obligations_for_group(
        &self,
        group_id: &GroupId,
    ) -> SessionResult<Vec<MaintenanceObligation>> {
        self.engine.check_group_live(group_id)?;
        Ok(self
            .storage
            .list_maintenance_obligations_for_group(group_id)?)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn delete_maintenance_obligation(&self, id: &MessageId) -> SessionResult<()> {
        Ok(self.storage.delete_maintenance_obligation(id)?)
    }

    /// Durable disposition of one stored message, for state-derived repair of
    /// an announcement the engine's in-memory event buffer could not deliver.
    pub fn stored_message_state(
        &self,
        id: &MessageId,
    ) -> SessionResult<Option<cgka_traits::MessageState>> {
        Ok(self.engine.stored_message_state(id)?)
    }

    /// What the sender's audit reads of one retained outbound Welcome.
    pub fn outbound_welcome_audit_facts(
        &self,
        id: &MessageId,
    ) -> SessionResult<Option<cgka_engine::engine::OutboundWelcomeAuditFacts>> {
        Ok(self.engine.outbound_welcome_audit_facts(id)?)
    }

    /// The invite Welcomes staged with the unconfirmed commit
    /// `origin_commit_id`, which its rollback retires.
    pub(crate) fn staged_invite_welcome_ids(
        &self,
        origin_commit_id: &MessageId,
    ) -> SessionResult<Vec<MessageId>> {
        Ok(self.engine.staged_invite_welcome_ids(origin_commit_id)?)
    }

    pub fn group_evolutions(&self) -> SessionResult<Vec<DurableGroupEvolution>> {
        Ok(self.storage.list_group_evolutions()?)
    }

    pub fn group_evolutions_for_group(
        &self,
        group_id: &GroupId,
    ) -> SessionResult<Vec<DurableGroupEvolution>> {
        self.engine.check_group_live(group_id)?;
        Ok(self.storage.list_group_evolutions_for_group(group_id)?)
    }

    pub fn put_group_evolution(&self, record: &DurableGroupEvolution) -> SessionResult<()> {
        Ok(self.storage.put_group_evolution(record)?)
    }

    pub fn own_leaf_hash(&self, group_id: &GroupId) -> SessionResult<Vec<u8>> {
        Ok(self.engine.own_leaf_hash(group_id)?)
    }

    /// See [`cgka_engine::Engine::issue_private_key_packages`].
    pub fn issue_private_key_packages(
        &mut self,
        recipient: &cgka_traits::app_components::DeviceSlotId,
        count: usize,
        request: Option<&MessageId>,
        now: u64,
    ) -> SessionResult<usize> {
        Ok(self
            .engine
            .issue_private_key_packages(recipient, count, request, now)?)
    }

    /// See [`cgka_engine::Engine::issue_private_key_packages_for_ciphersuite`].
    pub fn issue_private_key_packages_for_ciphersuite(
        &mut self,
        recipient: &cgka_traits::app_components::DeviceSlotId,
        count: usize,
        request: Option<&MessageId>,
        now: u64,
        ciphersuite: u16,
    ) -> SessionResult<usize> {
        let suite = cgka_engine::engine::validate_configured_ciphersuite(ciphersuite)?;
        Ok(self
            .engine
            .issue_private_key_packages_for_ciphersuite(recipient, count, request, now, suite)?)
    }

    pub fn issued_private_key_packages(
        &self,
    ) -> SessionResult<Vec<cgka_traits::storage::IssuedPrivateKeyPackage>> {
        Ok(self.engine.issued_private_key_packages()?)
    }

    pub fn set_private_key_package_hand_offs_queued(
        &mut self,
        references: &[Vec<u8>],
        queued: bool,
    ) -> SessionResult<()> {
        Ok(self
            .engine
            .set_private_key_package_hand_offs_queued(references, queued)?)
    }

    /// See [`cgka_engine::Engine::uncount_outdated_private_key_packages`].
    pub fn uncount_outdated_private_key_packages(&mut self) -> SessionResult<usize> {
        Ok(self.engine.uncount_outdated_private_key_packages()?)
    }

    /// When the earliest issued private KeyPackage expires.
    pub fn private_key_packages_next_expiry(&self) -> SessionResult<Option<u64>> {
        Ok(self.engine.private_key_packages_next_expiry()?)
    }

    /// See [`cgka_engine::Engine::discard_private_key_packages`].
    pub fn discard_private_key_packages(
        &mut self,
        now: u64,
        recipient: Option<&cgka_traits::app_components::DeviceSlotId>,
    ) -> SessionResult<usize> {
        Ok(self.engine.discard_private_key_packages(now, recipient)?)
    }

    /// Supported component ids this device's own leaf in `group_id` does not
    /// advertise yet; non-empty means a self-update would refresh the leaf.
    pub fn own_leaf_missing_app_components(
        &self,
        group_id: &GroupId,
    ) -> SessionResult<AppComponentSet> {
        Ok(self.engine.own_leaf_missing_app_components(group_id)?)
    }

    /// Whether this device's own leaf in `group_id` advertises a stale
    /// `capabilities.ciphersuites` list relative to `supported_ciphersuites`.
    pub fn own_leaf_ciphersuites_stale(&self, group_id: &GroupId) -> SessionResult<bool> {
        Ok(self.engine.own_leaf_ciphersuites_stale(group_id)?)
    }

    /// Whether this device's own leaf in `group_id` lists `ciphersuite` in
    /// `capabilities.ciphersuites`.
    pub fn own_leaf_advertises_ciphersuite_id(
        &self,
        group_id: &GroupId,
        ciphersuite: u16,
    ) -> SessionResult<bool> {
        Ok(self
            .engine
            .own_leaf_advertises_ciphersuite_id(group_id, ciphersuite)?)
    }

    /// Whether the live leaf belonging to `slot` in device group `group_id`
    /// advertises `ciphersuite` in `capabilities.ciphersuites`.
    pub fn sibling_leaf_advertises_ciphersuite_id(
        &self,
        group_id: &GroupId,
        roster: &DeviceRosterV1,
        slot: &DeviceSlotId,
        ciphersuite: u16,
    ) -> SessionResult<bool> {
        Ok(self.engine.sibling_leaf_advertises_ciphersuite_id(
            group_id,
            roster,
            slot,
            ciphersuite,
        )?)
    }

    /// Ciphersuite ids advertised by the live leaf belonging to `slot` in
    /// device group `group_id`.
    pub fn sibling_leaf_advertised_ciphersuites(
        &self,
        group_id: &GroupId,
        roster: &DeviceRosterV1,
        slot: &DeviceSlotId,
    ) -> SessionResult<Vec<u16>> {
        Ok(self
            .engine
            .sibling_leaf_advertised_ciphersuites(group_id, roster, slot)?)
    }

    /// Accounts with a leaf in `group_id` that does not advertise
    /// `component_id`; empty when every leaf does.
    #[cfg(any(test, feature = "test-support"))]
    pub fn app_component_support_blockers(
        &self,
        group_id: &GroupId,
        component_id: AppComponentId,
    ) -> Result<Vec<MemberId>, EngineError> {
        self.engine
            .app_component_support_blockers(group_id, component_id)
    }

    pub fn put_transport_fanout(&self, record: &DurableTransportFanout) -> SessionResult<()> {
        Ok(self.storage.put_transport_fanout(record)?)
    }

    pub fn transport_fanout(
        &self,
        id: &MessageId,
    ) -> SessionResult<Option<DurableTransportFanout>> {
        Ok(self.storage.transport_fanout(id)?)
    }

    pub(crate) fn transport_fanouts_by_ids(
        &self,
        ids: &[MessageId],
    ) -> SessionResult<HashMap<MessageId, DurableTransportFanout>> {
        Ok(self.storage.transport_fanouts_by_ids(ids)?)
    }

    pub fn transport_fanouts(&self) -> SessionResult<Vec<DurableTransportFanout>> {
        Ok(self.storage.list_transport_fanouts()?)
    }

    /// The fanouts that belong to a group; a Welcome's belongs to none.
    pub fn group_transport_fanouts(&self) -> SessionResult<Vec<DurableTransportFanout>> {
        Ok(self.storage.list_group_transport_fanouts()?)
    }

    /// Every fanout's retry schedule, without decoding its exact event.
    pub fn transport_fanout_schedules(&self) -> SessionResult<Vec<TransportFanoutSchedule>> {
        Ok(self.storage.list_transport_fanout_schedules()?)
    }

    pub fn delete_transport_fanout(&self, id: &MessageId) -> SessionResult<()> {
        Ok(self.storage.delete_transport_fanout(id)?)
    }

    pub fn periodic_maintenance_policy(&self) -> SessionResult<PeriodicMaintenancePolicy> {
        Ok(self.storage.periodic_maintenance_policy()?)
    }

    pub fn put_periodic_maintenance_policy(
        &self,
        policy: PeriodicMaintenancePolicy,
    ) -> SessionResult<()> {
        Ok(self.storage.put_periodic_maintenance_policy(policy)?)
    }

    /// Abandon a group locally without sending a leave or disband.
    #[cfg(any(test, feature = "test-support"))]
    pub fn forget_group_local(&mut self, group_id: &GroupId) -> SessionResult<bool> {
        self.forget_group_chain_local(group_id, &[])
    }

    #[cfg(feature = "test-support")]
    pub fn take_forget_engine_window_for_test(
        &mut self,
    ) -> Option<(std::time::Instant, std::time::Instant, bool)> {
        self.forget_engine_window.take()
    }

    /// Abandon a group and all extra wiped lineage hops locally in one durable
    /// wipe, capturing detached Welcome holds across every hop before mutating storage.
    pub fn forget_group_chain_local(
        &mut self,
        primary_group_id: &GroupId,
        extra_wiped_hops: &[GroupId],
    ) -> SessionResult<bool> {
        #[cfg(feature = "test-support")]
        {
            self.forget_engine_window = None;
        }
        let shared_holds = self.detached_welcome_holds.clone();
        let mut holds = shared_holds
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        // Forget deletes these rows, so capture their ids while their group
        // association is still readable. Borrow ids rather than copying them.
        let mut forgotten = Vec::new();
        for id in &self.detached_welcome_publishes {
            match self.storage.get_message(id) {
                Ok(record)
                    if &record.group_id == primary_group_id
                        || extra_wiped_hops.contains(&record.group_id) =>
                {
                    forgotten.push(id)
                }
                Ok(_) | Err(StorageError::NotFound) => {}
                Err(error) => return Err(error.into()),
            }
        }
        #[cfg(feature = "test-support")]
        let started = std::time::Instant::now();
        let result = self
            .engine
            .forget_group_chain_local(primary_group_id, extra_wiped_hops);
        #[cfg(feature = "test-support")]
        {
            let returned = std::time::Instant::now();
            self.forget_engine_window = Some((started, returned, result.is_ok()));
        }
        if result.is_ok() {
            for id in forgotten {
                *holds.entry(id.clone()).or_insert(None) = Some(WelcomeHold::Withdrawn);
            }
        }
        for id in &self.detached_welcome_publishes {
            let hold = holds.entry(id.clone()).or_insert(None);
            if *hold != Some(WelcomeHold::Withdrawn) {
                *hold = self.read_welcome_hold(id);
            }
        }
        Ok(result?)
    }

    pub fn group_record(&self, group_id: &GroupId) -> SessionResult<Group> {
        Ok(self.engine.group_record(group_id)?)
    }

    /// Undecryptable objects retained while stuck at the group's current
    /// epoch; see `Engine::deferred_stall_evidence`.
    pub fn deferred_stall_evidence(
        &mut self,
        group_id: &GroupId,
        limit: usize,
    ) -> SessionResult<cgka_traits::DeferredStallEvidence> {
        Ok(self.engine.deferred_stall_evidence(group_id, limit)?)
    }

    /// Undecryptable objects retained since `min_epoch` up to the group's
    /// current epoch; see `Engine::deferred_stall_evidence_since`.
    pub fn deferred_stall_evidence_since(
        &mut self,
        group_id: &GroupId,
        min_epoch: EpochId,
        limit: usize,
    ) -> SessionResult<cgka_traits::DeferredStallEvidence> {
        Ok(self
            .engine
            .deferred_stall_evidence_since(group_id, min_epoch, limit)?)
    }

    pub fn new_protocol_profile(&self) -> ProtocolProfile {
        self.engine.new_protocol_profile()
    }

    pub fn live_group_ids(&self) -> SessionResult<Vec<GroupId>> {
        Ok(self.engine.live_group_ids()?)
    }

    /// The stored outbound welcome for `id` along with its group, for
    /// re-delivering a welcome whose publish failed after the commit was
    /// already confirmed (mdk#352).
    pub fn stored_sent_welcome(
        &self,
        id: &MessageId,
    ) -> SessionResult<(GroupId, TransportMessage)> {
        Ok(self.engine.stored_sent_welcome(id)?)
    }

    /// Retained outbound Welcomes that have not yet met their independent
    /// delivery policy. This is derived from the engine's transactional
    /// message store, so it survives a crash before app projection writes.
    pub fn outstanding_sent_welcomes(&self) -> SessionResult<Vec<(GroupId, TransportMessage)>> {
        Ok(self.engine.outstanding_sent_welcomes()?)
    }

    /// See `Engine::outbound_welcome_work`.
    pub(crate) fn outbound_welcome_work(&self) -> SessionResult<OutboundWelcomeWork> {
        Ok(self.engine.outbound_welcome_work()?)
    }

    /// See `Engine::outbound_welcome_work_in`.
    pub(crate) fn outbound_welcome_work_in(
        &self,
        group_id: &GroupId,
    ) -> SessionResult<Option<OutboundWelcomeWork>> {
        Ok(self.engine.outbound_welcome_work_in(group_id)?)
    }

    /// See `Engine::outbound_welcome_status`.
    pub(crate) fn outbound_welcome_status(
        &self,
        id: &MessageId,
        now: Timestamp,
    ) -> SessionResult<OutboundWelcomeStatus> {
        Ok(self.engine.outbound_welcome_status(id, now)?)
    }

    pub(crate) fn stored_outbound_welcome_status(
        &self,
        id: &MessageId,
        now: Timestamp,
    ) -> SessionResult<OutboundWelcomeStatus> {
        Ok(self.engine.stored_outbound_welcome_status(id, now)?)
    }

    pub(crate) fn stored_outbound_welcome_outcomes(
        &self,
        ids: &[MessageId],
        now: Timestamp,
    ) -> SessionResult<HashMap<MessageId, (OutboundWelcomeStatus, Option<Timestamp>)>> {
        Ok(self.engine.stored_outbound_welcome_outcomes(ids, now)?)
    }

    /// Detached starts and PoW retries take selection before the hold map.
    /// Forget can use this gate without staging temporary holds: its write
    /// and the corresponding hold updates run without yielding.
    pub(super) async fn lock_welcome_selection(&self) -> futures::lock::OwnedMutexGuard<()> {
        self.welcome_selection.clone().lock_owned().await
    }

    /// Native selection may yield or be cancelled after changing stored state.
    /// Until it returns, queued attempts must not use their earlier permit.
    async fn pause_welcome_publishes(&self) -> futures::lock::OwnedMutexGuard<()> {
        let selection = self.lock_welcome_selection().await;
        self.hold_welcome_publishes();
        selection
    }

    /// Run a synchronous engine mutation behind the Welcome-publish fence,
    /// always refreshing Welcome holds before releasing the fence (even if the
    /// engine returns `Err`).
    async fn run_engine_paused<T>(
        &mut self,
        operation: impl FnOnce(&mut Engine<SqliteAccountStorage>) -> T,
    ) -> T {
        let _selection = self.pause_welcome_publishes().await;
        let result = operation(&mut self.engine);
        self.refresh_welcome_holds();
        result
    }

    fn lock_welcome_holds(
        &self,
    ) -> std::sync::MutexGuard<'_, HashMap<MessageId, Option<WelcomeHold>>> {
        self.detached_welcome_holds
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn hold_welcome_publishes(&self) {
        let mut holds = self.lock_welcome_holds();
        for hold in holds.values_mut() {
            if *hold != Some(WelcomeHold::Withdrawn) {
                *hold = Some(WelcomeHold::AwaitsCommit);
            }
        }
    }

    /// Refresh reserved attempts before yielding after native state changes.
    /// An unreadable origin holds its debt rather than allowing stale I/O.
    pub(super) fn refresh_welcome_holds(&self) {
        let refreshed = self.read_welcome_holds();
        let mut holds = self.lock_welcome_holds();
        Self::apply_welcome_holds(&mut holds, refreshed);
    }

    fn apply_welcome_holds(
        holds: &mut HashMap<MessageId, Option<WelcomeHold>>,
        updates: Vec<(MessageId, Option<WelcomeHold>)>,
    ) {
        for (id, hold) in updates {
            let current = holds.entry(id).or_insert(None);
            if *current != Some(WelcomeHold::Withdrawn) {
                *current = hold;
            }
        }
    }

    fn read_welcome_holds(&self) -> Vec<(MessageId, Option<WelcomeHold>)> {
        let ids = self
            .detached_welcome_publishes
            .iter()
            .cloned()
            .collect::<Vec<_>>();
        match self.engine.sent_welcome_publish_holds(&ids) {
            Ok(holds) => ids
                .into_iter()
                .map(|id| {
                    let (withdrawn, waiting) = holds.get(&id).copied().unwrap_or_default();
                    let hold = if withdrawn {
                        Some(WelcomeHold::Withdrawn)
                    } else if waiting {
                        Some(WelcomeHold::AwaitsCommit)
                    } else {
                        None
                    };
                    (id, hold)
                })
                .collect(),
            // A read error must hold only the affected Welcome, as the
            // single-id path does. Normal batches never pay this fallback.
            Err(_) => ids
                .into_iter()
                .map(|id| {
                    let hold = self.read_welcome_hold(&id);
                    (id, hold)
                })
                .collect(),
        }
    }

    fn read_welcome_hold(&self, id: &MessageId) -> Option<WelcomeHold> {
        let current = self.sent_welcome_withdrawn(id).and_then(|withdrawn| {
            if withdrawn {
                return Ok(Some(WelcomeHold::Withdrawn));
            }
            self.sent_welcome_awaits_commit(id)
                .map(|waiting| waiting.then_some(WelcomeHold::AwaitsCommit))
        });
        match current {
            Ok(current) => current,
            Err(error) => {
                tracing::warn!(
                    target: TRACE_TARGET,
                    method = "refresh_welcome_holds",
                    transient = error.is_transient(),
                    "detached Welcome held until its origin is readable"
                );
                Some(WelcomeHold::AwaitsCommit)
            }
        }
    }

    /// The adapter holds this mutex through its first poll. Keep it locked
    /// through a synchronous mutation and reconciliation, so a task cannot
    /// mistake a temporary hold for its final disposition. These paths do not
    /// await; unlike async selection, their SQLite work runs under the lock.
    fn with_welcome_publishes_paused<T>(&mut self, operation: impl FnOnce(&mut Self) -> T) -> T {
        let shared_holds = self.detached_welcome_holds.clone();
        let mut holds = shared_holds
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let result = operation(self);
        Self::apply_welcome_holds(&mut holds, self.read_welcome_holds());
        result
    }

    /// See `Engine::sent_welcome_deliver_until`.
    pub fn sent_welcome_deliver_until(&self, id: &MessageId) -> SessionResult<Option<Timestamp>> {
        Ok(self.engine.sent_welcome_deliver_until(id)?)
    }

    /// See `Engine::sent_welcome_awaits_commit`.
    pub fn sent_welcome_awaits_commit(&self, id: &MessageId) -> SessionResult<bool> {
        Ok(self.engine.sent_welcome_awaits_commit(id)?)
    }

    /// IDs of delivery-aware outbound Welcomes, including completed ones.
    pub fn tracked_outbound_welcome_ids(&self) -> SessionResult<Vec<MessageId>> {
        Ok(self.engine.tracked_outbound_welcome_ids()?)
    }

    /// Outstanding Welcome obligations and tracked IDs from one engine scan.
    pub fn welcome_delivery_index(&self) -> SessionResult<WelcomeDeliveryIndex> {
        Ok(self.engine.welcome_delivery_index()?)
    }

    /// Complete one retained outbound Welcome delivery obligation after the
    /// transport reports the required acknowledgements.
    pub fn mark_sent_welcome_delivered(&self, id: &MessageId) -> SessionResult<()> {
        Ok(self.engine.mark_sent_welcome_delivered(id)?)
    }

    /// See `Engine::withdraw_sent_welcome`.
    pub fn withdraw_sent_welcome(&self, id: &MessageId) -> SessionResult<WelcomeWithdrawal> {
        let mut holds = self.lock_welcome_holds();
        let withdrawal = self.engine.withdraw_sent_welcome(id)?;
        if withdrawal != WelcomeWithdrawal::AlreadyDelivered
            && let Some(hold) = holds.get_mut(id)
        {
            *hold = Some(WelcomeHold::Withdrawn);
        }
        Ok(withdrawal)
    }

    /// See `Engine::expire_sent_welcome`. A detached wave reserving the
    /// Welcome skips every attempt it has not started, as after a withdrawal.
    pub fn expire_sent_welcome(
        &self,
        id: &MessageId,
        now: Timestamp,
    ) -> SessionResult<Option<WelcomeExpiry>> {
        let mut holds = self.lock_welcome_holds();
        let expiry = self.engine.expire_sent_welcome(id, now)?;
        if expiry.is_some()
            && let Some(hold) = holds.get_mut(id)
        {
            *hold = Some(WelcomeHold::Withdrawn);
        }
        Ok(expiry)
    }

    /// See `Engine::record_sent_welcome_expiry`.
    pub(crate) fn record_sent_welcome_expiry(&self, id: &MessageId) -> SessionResult<()> {
        Ok(self.engine.record_sent_welcome_expiry(id)?)
    }

    /// See `Engine::unrecorded_welcome_expiries`.
    pub(crate) fn unrecorded_welcome_expiries(
        &self,
    ) -> SessionResult<cgka_engine::engine::UnrecordedWelcomeExpiries> {
        Ok(self.engine.unrecorded_welcome_expiries()?)
    }

    /// See `Engine::unrecorded_welcome_expiries_in`.
    pub(crate) fn unrecorded_welcome_expiries_in(
        &self,
        group_id: &GroupId,
    ) -> SessionResult<Vec<MessageId>> {
        Ok(self.engine.unrecorded_welcome_expiries_in(group_id)?)
    }

    /// See `Engine::sent_welcomes_for_key_package`.
    pub fn sent_welcomes_for_key_package(
        &self,
        group_id: &GroupId,
        key_package_ref: &[u8],
    ) -> SessionResult<Vec<MessageId>> {
        Ok(self
            .engine
            .sent_welcomes_for_key_package(group_id, key_package_ref)?)
    }

    /// See `Engine::sent_welcome_withdrawn`.
    pub fn sent_welcome_withdrawn(&self, id: &MessageId) -> SessionResult<bool> {
        Ok(self.engine.sent_welcome_withdrawn(id)?)
    }

    /// Stored groups that failed session-open hydration and were skipped
    /// (mdk#151 / #417), paired with their coarse quarantine reason.
    /// Backs the application's per-group recovery surface (mdk#426).
    pub fn quarantined_groups(&self) -> Vec<(GroupId, GroupHydrationQuarantineReason)> {
        self.engine.quarantined_groups()
    }

    /// Number of currently quarantined groups without cloning their identities.
    pub fn quarantined_group_count(&self) -> usize {
        self.engine.quarantined_group_count()
    }

    /// Re-attempt hydration of a single quarantined group. Returns `Ok(true)`
    /// if the group recovered and is now live, `Ok(false)` if it is still
    /// unhealthy and stays quarantined. Errors with `UnknownGroup` if the id is
    /// not currently quarantined. Non-destructive: never edits stored state
    /// beyond the crash-recovery already performed at open, never re-joins, and
    /// never discards local history.
    pub fn retry_hydrate_quarantined_group(&mut self, group_id: &GroupId) -> SessionResult<bool> {
        self.with_welcome_publishes_paused(|session| {
            let recovered = session.engine.retry_hydrate_quarantined_group(group_id)?;
            session.founding_welcomes_unfinished |= recovered;
            Ok(recovered)
        })
    }

    /// Group ids the session-open cheap pass seeded whose full hydration has
    /// not run yet (mdk#1161), route-backfill-pending groups first. Empty
    /// once the background hydration pipeline (or eager open) has drained.
    pub fn unhydrated_group_ids(&self) -> Vec<GroupId> {
        self.engine.unhydrated_group_ids()
    }

    /// Whether any durable deferred `ReInit` Welcome awaits re-evaluation.
    pub fn has_pending_deferred_reinit_welcomes(&self) -> bool {
        self.engine.has_pending_deferred_reinit_welcomes()
    }

    /// Retry all durable deferred `ReInit` Welcomes and return how many joined.
    pub fn reevaluate_pending_reinit_welcomes(&mut self) -> SessionResult<usize> {
        self.with_welcome_publishes_paused(|session| {
            Ok(session.engine.reevaluate_pending_reinit_welcomes()?)
        })
    }

    /// See [`cgka_engine::engine::Engine::reinit_readiness`].
    pub fn reinit_readiness(
        &self,
        group_id: &GroupId,
        target_ciphersuite: u16,
    ) -> SessionResult<cgka_engine::reinit::ReInitReadiness> {
        let target = cgka_engine::engine::validate_configured_ciphersuite(target_ciphersuite)?;
        Ok(self.engine.reinit_readiness(group_id, target)?)
    }

    /// See [`cgka_engine::engine::Engine::reinit_phase2_owed_group_ids`].
    pub fn reinit_phase2_owed_group_ids(&self) -> SessionResult<Vec<GroupId>> {
        Ok(self.engine.reinit_phase2_owed_group_ids()?)
    }

    /// Send a `kind 462` KeyPackage request for `target_ciphersuite` under
    /// `request_id`; see
    /// [`cgka_engine::engine::Engine::send_reinit_key_package_request`].
    pub async fn send_reinit_key_package_request(
        &mut self,
        group_id: &GroupId,
        target_ciphersuite: u16,
        request_id: String,
    ) -> SessionResult<SessionEffects> {
        let target = cgka_engine::engine::validate_configured_ciphersuite(target_ciphersuite)?;
        let result = self
            .run_engine_paused(|engine| {
                engine.send_reinit_key_package_request(group_id, target, Some(request_id))
            })
            .await?;
        Ok(self.collect_effects(vec![result]))
    }

    /// Answer a received `kind 462` request with this device's `kind 463`
    /// offer, or `None` when none is owed; see
    /// [`cgka_engine::engine::Engine::respond_to_reinit_request`].
    pub async fn respond_to_reinit_request(
        &mut self,
        group_id: &GroupId,
        sender_leaf_index: u32,
        sender: &MemberId,
        event: &cgka_traits::MarmotAppEvent,
    ) -> SessionResult<Option<SessionEffects>> {
        let result = self
            .run_engine_paused(|engine| {
                engine.respond_to_reinit_request(group_id, sender_leaf_index, sender, event)
            })
            .await?;
        Ok(result.map(|result| self.collect_effects(vec![result])))
    }

    /// See
    /// [`cgka_engine::engine::Engine::reinit_upgrade_account_proof_transition`].
    pub fn reinit_upgrade_account_proof_transition(
        &self,
        group_id: &GroupId,
        target_ciphersuite: u16,
    ) -> SessionResult<ReInitAccountProofTransition> {
        let target = cgka_engine::engine::validate_configured_ciphersuite(target_ciphersuite)?;
        Ok(self
            .engine
            .reinit_upgrade_account_proof_transition(group_id, target)?)
    }

    /// Stage this device's `ReInit` Commit of `group_id` to
    /// `target_ciphersuite` with `account_proof_transition`; see
    /// [`cgka_engine::engine::Engine::prepare_reinit_commit_with_account_proof_transition`].
    pub async fn prepare_reinit_commit(
        &mut self,
        group_id: &GroupId,
        target_ciphersuite: u16,
        account_proof_transition: ReInitAccountProofTransition,
    ) -> SessionResult<SessionEffects> {
        let target = cgka_engine::engine::validate_configured_ciphersuite(target_ciphersuite)?;
        let result = self
            .run_engine_paused(|engine| {
                engine.prepare_reinit_commit_with_account_proof_transition(
                    group_id,
                    target,
                    None,
                    account_proof_transition,
                )
            })
            .await?;
        Ok(self.collect_effects(vec![result]))
    }

    /// Phase 2's Welcomes for a `ReInit` of `group_id` to
    /// `target_ciphersuite` with `account_proof_transition` that is not
    /// committed yet, inline and, when
    /// `by_reference` and every offer takes it, with the tree by reference,
    /// measured without a durable write (mdk#4199); see
    /// [`cgka_engine::engine::Engine::measure_reinit_phase2_before_commit`].
    pub fn measure_reinit_phase2_before_commit(
        &self,
        group_id: &GroupId,
        target_ciphersuite: u16,
        account_proof_transition: ReInitAccountProofTransition,
        by_reference: bool,
    ) -> SessionResult<ReInitPhase2DeliveryMeasurement> {
        let target = cgka_engine::engine::validate_configured_ciphersuite(target_ciphersuite)?;
        Ok(self.engine.measure_reinit_phase2_before_commit(
            group_id,
            target,
            account_proof_transition,
            by_reference,
        )?)
    }

    /// Create `G_new` as the `primary_creator` of `old_group_id`'s settled
    /// `ReInit` (Phase 2) and hand its Epoch-1 Welcomes to the founding
    /// Welcome path, as a create does. The effects carry
    /// [`GroupEvent::GroupCreated`] for `G_new`. Phase 2 is idempotent: a
    /// retry after `G_new` was created returns the same Welcomes.
    pub async fn complete_reinit_phase2(
        &mut self,
        old_group_id: &GroupId,
    ) -> SessionResult<SessionEffects> {
        let _selection = self.pause_welcome_publishes().await;
        let output = self.engine.complete_reinit_phase2(old_group_id);
        self.refresh_welcome_holds();
        self.reinit_phase2_effects(output?, &HashMap::new()).await
    }

    /// Phase 2's inline Welcomes, built without creating `G_new`, so the
    /// caller can choose inline or external delivery by their size; `None`
    /// once `G_new` exists. See
    /// [`cgka_engine::engine::Engine::measure_reinit_phase2_inline_welcomes`].
    pub fn measure_reinit_phase2_inline_welcomes(
        &mut self,
        old_group_id: &GroupId,
    ) -> SessionResult<Option<ReInitPhase2InlineMeasurement>> {
        Ok(self
            .engine
            .measure_reinit_phase2_inline_welcomes(old_group_id)?)
    }

    /// Stage Phase 2 with the ratchet tree by reference (mdk#4191); see
    /// [`cgka_engine::engine::Engine::prepare_reinit_phase2_reference`].
    pub fn prepare_reinit_phase2_reference(
        &mut self,
        old_group_id: &GroupId,
    ) -> SessionResult<SessionPreparedReInitPhase2> {
        Ok(self.engine.prepare_reinit_phase2_reference(old_group_id)?)
    }

    /// Create `G_new` from a prepared external-tree Phase 2 whose blob is
    /// uploaded, and seal its Welcomes with the tree reference, as
    /// [`Self::complete_reinit_phase2`] does inline.
    pub(crate) async fn commit_prepared_reinit_phase2(
        &mut self,
        prepared: SessionPreparedReInitPhase2,
        welcome: FoundingWelcomeOptions<'_>,
    ) -> SessionResult<SessionEffects> {
        let _selection = self.pause_welcome_publishes().await;
        let output = self
            .engine
            .commit_prepared_reinit_phase2(prepared, welcome.size_check);
        self.refresh_welcome_holds();
        self.reinit_phase2_effects(output?, welcome.pow_targets)
            .await
    }

    /// Abandon a prepared external-tree Phase 2; it stays owed.
    pub fn abort_prepared_reinit_phase2(
        &self,
        prepared: SessionPreparedReInitPhase2,
        reason: &str,
    ) -> SessionResult<()> {
        Ok(self.engine.abort_prepared_reinit_phase2(prepared, reason)?)
    }

    /// A Phase 2's effects: its Welcomes on the founding path, then
    /// [`GroupEvent::GroupCreated`] for `G_new`.
    async fn reinit_phase2_effects(
        &mut self,
        output: cgka_engine::reinit::ReInitPhase2Output,
        welcome_pow: &HashMap<MemberId, u8>,
    ) -> SessionResult<SessionEffects> {
        let new_group_id = output.new_group_id.clone();
        let mut effects = self
            .create_effects(
                &new_group_id,
                SendResult::FoundingGroupCreated {
                    welcomes: output.welcomes,
                },
                welcome_pow,
            )
            .await?;
        effects.events.push(GroupEvent::GroupCreated {
            group_id: new_group_id,
        });
        Ok(effects)
    }

    /// Fully hydrate one seeded group now. Returns `Ok(true)` when the group
    /// is live after the call (hydrated now, or it already was), `Ok(false)`
    /// when hydration failed and the group moved to the quarantine surface —
    /// the same terminal state an open-time hydration failure produces.
    pub fn ensure_group_hydrated(&mut self, group_id: &GroupId) -> SessionResult<bool> {
        self.with_welcome_publishes_paused(|session| {
            let was_unhydrated = matches!(
                session.engine.check_group_live(group_id),
                Err(EngineError::GroupNotHydrated(_))
            );
            match session.engine.ensure_hydrated(group_id) {
                Ok(()) => {
                    session.founding_welcomes_unfinished |= was_unhydrated;
                    Ok(true)
                }
                Err(EngineError::UnknownGroup(_)) => Ok(false),
                Err(other) => Err(other.into()),
            }
        })
    }

    fn hydration_batch(&mut self, order: &[GroupId], limit: usize) -> Vec<GroupId> {
        let pending = |id: &GroupId| {
            matches!(
                self.engine.check_group_live(id),
                Err(EngineError::GroupNotHydrated(_))
            )
        };
        let cursor = &mut self.hydration_cursor;
        // The caller can reorder even the same slice in place. Only skip
        // choices that are unchanged and were exhausted on earlier turns.
        if !order.starts_with(&cursor.consumed) {
            cursor.consumed.clear();
        }
        let mut batch = Vec::with_capacity(limit);
        let mut selected = HashSet::new();
        for id in &order[cursor.consumed.len()..] {
            if batch.len() == limit {
                break;
            }
            cursor.consumed.push(id.clone());
            if pending(id) && selected.insert(id) {
                batch.push(id.clone());
            }
        }
        // Keep the engine's route-backfill-first order. Foreground work or
        // changed preferences may already have promoted a queued group.
        if batch.len() < limit && cursor.fallback.len() == 0 {
            cursor.fallback = self.engine.unhydrated_group_ids().into_iter();
        }
        while batch.len() < limit {
            let Some(id) = cursor.fallback.next() else {
                break;
            };
            if !selected.contains(&id) && pending(&id) {
                batch.push(id);
            }
        }
        batch
    }

    /// One bounded background-pipeline step (mdk#1161): fully hydrate up to
    /// `budget` still-unhydrated groups, preferring the caller-supplied order
    /// (the app passes chat-list recency); groups not named in `order` drain
    /// afterwards. Per-group failures quarantine that group and continue.
    /// Aggregate counts only — safe for telemetry.
    pub fn hydrate_next_groups(
        &mut self,
        order: &[GroupId],
        budget: usize,
    ) -> SessionResult<HydrationProgress> {
        let pending = self.engine.unhydrated_group_count();
        let batch = self.hydration_batch(order, budget.min(pending));
        let mut progress = HydrationProgress {
            remaining: pending - batch.len(),
            ..HydrationProgress::default()
        };
        if progress.remaining == 0 {
            self.hydration_cursor = HydrationCursor::default();
        }
        let retry_deferred_welcomes = budget > 0
            && progress.remaining == 0
            && self.engine.has_pending_deferred_reinit_welcomes();
        if !batch.is_empty() || retry_deferred_welcomes {
            self.with_welcome_publishes_paused(|session| -> SessionResult<()> {
                for outcome in session.engine.ensure_hydrated_batch(&batch) {
                    match outcome {
                        Ok(()) => {
                            session.founding_welcomes_unfinished = true;
                            progress.hydrated += 1;
                        }
                        Err(EngineError::UnknownGroup(_)) => progress.quarantined += 1,
                        Err(other) => {
                            session.hydration_cursor = HydrationCursor::default();
                            return Err(other.into());
                        }
                    }
                }
                if retry_deferred_welcomes
                    && session.engine.has_pending_deferred_reinit_welcomes()
                    && session.engine.reevaluate_pending_reinit_welcomes().is_err()
                {
                    tracing::debug!(
                        target: TRACE_TARGET,
                        method = "hydrate_next_groups",
                        error_kind = "reevaluate_pending_reinit_welcomes_failed",
                        "deferred ReInit Welcome retry after background hydration failed cleanly; retained for retry"
                    );
                }
                Ok(())
            })?;
        }
        Ok(progress)
    }

    pub fn admin_pubkeys(&self, group_id: &GroupId) -> SessionResult<Vec<[u8; 32]>> {
        Ok(self.engine.admin_pubkeys(group_id)?)
    }

    /// See [`cgka_engine::engine::Engine::member_add_leaf_not_afters`].
    pub fn member_add_leaf_not_afters(
        &self,
        group_id: &GroupId,
    ) -> SessionResult<std::collections::HashMap<MemberId, u64>> {
        Ok(self.engine.member_add_leaf_not_afters(group_id)?)
    }

    /// See [`cgka_engine::engine::Engine::write_moved_status_for_tests`].
    #[cfg(feature = "test-policy-overrides")]
    pub fn write_moved_status_for_tests(&self) {
        self.engine.write_moved_status_for_tests();
    }

    /// See [`cgka_engine::engine::Engine::set_device_tag_group`].
    pub fn set_device_tag_group(&mut self, group_id: Option<GroupId>) -> SessionResult<()> {
        Ok(self.engine.set_device_tag_group(group_id)?)
    }

    /// See [`cgka_engine::engine::Engine::member_device_tag_claim`].
    pub fn member_device_tag_claim(
        &self,
        group_id: &GroupId,
        epoch: EpochId,
        leaf_index: u32,
        roster: &DeviceRosterV1,
    ) -> SessionResult<Option<DeviceTagClaim>> {
        Ok(self
            .engine
            .member_device_tag_claim(group_id, epoch, leaf_index, roster)?)
    }

    /// See [`cgka_engine::engine::Engine::member_device_tag_claim_at`].
    pub fn member_device_tag_claim_at(
        &self,
        group_id: &GroupId,
        epoch: EpochId,
        leaf_index: u32,
        roster: &DeviceRosterV1,
    ) -> SessionResult<Option<DeviceTagClaim>> {
        Ok(self
            .engine
            .member_device_tag_claim_at(group_id, epoch, leaf_index, roster)?)
    }

    /// See [`cgka_engine::engine::Engine::own_account_leaf_claims`].
    pub fn own_account_leaf_claims(
        &self,
        group_id: &GroupId,
        roster: &DeviceRosterV1,
    ) -> SessionResult<Vec<(Vec<u8>, DeviceTagClaim)>> {
        Ok(self.engine.own_account_leaf_claims(group_id, roster)?)
    }

    /// See [`cgka_engine::engine::Engine::made_device_links`].
    pub fn made_device_links(
        &self,
        group_id: &GroupId,
        roster: &DeviceRosterV1,
    ) -> SessionResult<std::collections::BTreeSet<cgka_traits::app_components::DeviceSlotId>> {
        Ok(self.engine.made_device_links(group_id, roster)?)
    }

    /// See [`cgka_engine::engine::Engine::own_device_leaves`].
    pub fn own_device_leaves(
        &self,
        group_id: &GroupId,
        roster: &DeviceRosterV1,
        slot: &cgka_traits::app_components::DeviceSlotId,
        tag_signature_key: Option<&[u8]>,
    ) -> SessionResult<Vec<cgka_traits::app_components::OwnDeviceLeaf>> {
        Ok(self
            .engine
            .own_device_leaves(group_id, roster, slot, tag_signature_key)?)
    }

    /// See [`cgka_engine::engine::Engine::own_account_leaves_tagged_by`].
    pub fn own_account_leaves_tagged_by(
        &self,
        group_id: &GroupId,
        leaf_tag_key: &[u8; 32],
        keys: &[RosterTagKey],
    ) -> SessionResult<Vec<(Vec<u8>, cgka_traits::app_components::DeviceSlotId)>> {
        Ok(self
            .engine
            .own_account_leaves_tagged_by(group_id, leaf_tag_key, keys)?)
    }

    pub fn app_component(
        &self,
        group_id: &GroupId,
        component_id: AppComponentId,
    ) -> SessionResult<Option<Vec<u8>>> {
        Ok(self.engine.app_component(group_id, component_id)?)
    }

    /// Batched [`Self::app_component`]: one engine state load answers every id.
    pub fn app_components(
        &self,
        group_id: &GroupId,
        component_ids: &[AppComponentId],
    ) -> SessionResult<Vec<Option<Vec<u8>>>> {
        Ok(self.engine.app_components(group_id, component_ids)?)
    }

    /// See `Engine::app_owned_components` (mdk#3273).
    pub fn app_owned_components(
        &self,
        group_id: &GroupId,
    ) -> SessionResult<Vec<(AppComponentId, Vec<u8>)>> {
        Ok(self.engine.app_owned_components(group_id)?)
    }

    /// See `Engine::group_change_generations` (mdk#3273).
    pub fn group_change_generations<'a>(
        &self,
        group_ids: impl IntoIterator<Item = &'a GroupId>,
    ) -> Vec<cgka_engine::change_generation::GroupChangeGeneration> {
        self.engine.group_change_generations(group_ids)
    }

    pub fn safe_export_secret(
        &mut self,
        group_id: &GroupId,
        component_id: AppComponentId,
    ) -> Result<SecretBytes, EngineError> {
        self.engine.safe_export_secret(group_id, component_id)
    }

    pub fn exporter_secret(
        &self,
        group_id: &GroupId,
        label: &str,
        length: usize,
    ) -> Result<SecretBytes, EngineError> {
        let context = self.engine.group_context(group_id)?;
        context
            .exporter_secret(label, length)
            .ok_or_else(|| EngineError::Other(format!("missing exporter secret for label {label}")))
    }

    /// The group's epoch and the branch it is on, for pinning an epoch-bound
    /// application message.
    pub fn epoch_pin(&self, group_id: &GroupId) -> Result<EpochPin, EngineError> {
        self.engine.epoch_pin(group_id)
    }

    pub fn exporter_secret_with_epoch(
        &self,
        group_id: &GroupId,
        label: &str,
        length: usize,
    ) -> Result<(EpochId, SecretBytes), EngineError> {
        let context = self.engine.group_context(group_id)?;
        let epoch = context.epoch();
        let secret = context.exporter_secret(label, length).ok_or_else(|| {
            EngineError::Other(format!("missing exporter secret for label {label}"))
        })?;
        Ok((epoch, secret))
    }

    /// Encrypted-media exporter secret of a past epoch, derived from its
    /// retained anchor; `Ok(None)` when no usable anchor remains.
    pub fn retained_encrypted_media_exporter_secret(
        &self,
        group_id: &GroupId,
        epoch: EpochId,
    ) -> Result<Option<SecretBytes>, EngineError> {
        self.engine
            .retained_encrypted_media_exporter_secret(group_id, epoch)
    }

    pub fn safe_export_secret_with_epoch(
        &mut self,
        group_id: &GroupId,
        component_id: AppComponentId,
    ) -> Result<(EpochId, SecretBytes), EngineError> {
        self.engine
            .safe_export_secret_with_epoch(group_id, component_id)
    }

    pub fn current_safe_export_epoch(
        &self,
        group_id: &GroupId,
        component_id: AppComponentId,
    ) -> Result<EpochId, EngineError> {
        self.engine
            .current_safe_export_epoch(group_id, component_id)
    }

    pub fn invite_key_package_requirements(
        &self,
        group_id: &GroupId,
    ) -> Result<cgka_engine::key_package::KeyPackageRequirements, EngineError> {
        self.engine.invite_key_package_requirements(group_id)
    }

    /// See [`cgka_engine::Engine::sibling_leaf_supports`].
    pub fn sibling_leaf_supports(
        &self,
        group_id: &GroupId,
        roster: &DeviceRosterV1,
        slot: &cgka_traits::app_components::DeviceSlotId,
        requirements: &cgka_engine::key_package::KeyPackageRequirements,
    ) -> Result<bool, EngineError> {
        self.engine
            .sibling_leaf_supports(group_id, roster, slot, requirements)
    }

    pub fn create_key_package_requirements(
        &self,
        request: &CreateGroupRequest,
    ) -> Result<cgka_engine::key_package::KeyPackageRequirements, EngineError> {
        self.engine.create_key_package_requirements(request)
    }

    /// See [`cgka_engine::Engine::create_key_package_requirements_for_ciphersuite`].
    pub fn create_key_package_requirements_for_ciphersuite(
        &self,
        request: &CreateGroupRequest,
        ciphersuite: u16,
    ) -> Result<cgka_engine::key_package::KeyPackageRequirements, EngineError> {
        let suite = cgka_engine::engine::validate_configured_ciphersuite(ciphersuite)?;
        self.engine
            .create_key_package_requirements_for_ciphersuite(request, suite)
    }

    pub fn constructable_capabilities(
        &self,
        key_packages: &[KeyPackage],
    ) -> Result<cgka_traits::capabilities::GroupCapabilities, EngineError> {
        self.engine.constructable_capabilities(key_packages)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub async fn create_group(
        &mut self,
        req: CreateGroupRequest,
    ) -> SessionResult<CreateGroupEffects> {
        self.create_group_with_options(
            req,
            CreateGroupOptions::default(),
            AuditEventContext::default(),
        )
        .await
    }

    /// Create a group as `options` say; see
    /// [`cgka_engine::Engine::create_group_with_options`]. Its Welcomes are
    /// neither checked for size nor given proof of work.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn create_group_with_options(
        &mut self,
        req: CreateGroupRequest,
        options: CreateGroupOptions,
        context: AuditEventContext,
    ) -> SessionResult<CreateGroupEffects> {
        let unchecked = FoundingWelcomeOptions {
            size_check: None,
            pow_targets: &HashMap::new(),
        };
        self.create_group_with_welcome_options(req, options, unchecked, context)
            .await
    }

    pub(crate) async fn create_group_with_welcome_options(
        &mut self,
        req: CreateGroupRequest,
        options: CreateGroupOptions,
        welcome: FoundingWelcomeOptions<'_>,
        context: AuditEventContext,
    ) -> SessionResult<CreateGroupEffects> {
        tracing::debug!(
            target: TRACE_TARGET,
            method = "create_group_with_welcome_options",
            invitee_count = req.members.len(),
            sibling_count = options.siblings.len(),
            required_feature_count = req.required_features.len(),
            initial_admin_count = req.initial_admins.len(),
            "creating group"
        );
        let _selection = self.pause_welcome_publishes().await;
        let result =
            self.engine
                .create_group_with_options(req, options, welcome.size_check, Some(context));
        self.refresh_welcome_holds();
        let (group_id, result) = result?;
        tracing::debug!(
            target: TRACE_TARGET,
            method = "create_group_with_welcome_options",
            "group created"
        );
        let effects = self
            .create_effects(&group_id, result, welcome.pow_targets)
            .await?;
        Ok(CreateGroupEffects { group_id, effects })
    }

    pub fn validate_legacy_invitees_for_founded_group(
        &self,
        full_req: &CreateGroupRequest,
        options: &CreateGroupOptions,
        founding_members: &[KeyPackage],
        legacy_members: &[KeyPackage],
    ) -> SessionResult<()> {
        Ok(self.engine.validate_legacy_invitees_for_founded_group(
            full_req,
            options,
            founding_members,
            legacy_members,
        )?)
    }

    pub fn measure_founding_inline_welcomes(
        &self,
        req: &CreateGroupRequest,
        options: &CreateGroupOptions,
    ) -> SessionResult<FoundingInlineMeasurement> {
        Ok(self.engine.measure_founding_inline_welcomes(req, options)?)
    }

    pub fn prepare_founding_create_reference(
        &self,
        req: CreateGroupRequest,
        options: CreateGroupOptions,
    ) -> SessionResult<SessionPreparedFoundingCreate> {
        Ok(self
            .engine
            .prepare_founding_create_reference(req, options)?)
    }

    pub(crate) async fn commit_prepared_founding_create_with_pow_and_audit_context(
        &mut self,
        prepared: SessionPreparedFoundingCreate,
        welcome_check: Option<&dyn cgka_traits::WelcomeSizeCheck>,
        welcome_pow: &HashMap<MemberId, u8>,
        context: AuditEventContext,
    ) -> SessionResult<CreateGroupEffects> {
        let _selection = self.pause_welcome_publishes().await;
        let result =
            self.engine
                .commit_prepared_founding_create(prepared, welcome_check, Some(context));
        self.refresh_welcome_holds();
        let (group_id, result) = result?;
        let effects = self.create_effects(&group_id, result, welcome_pow).await?;
        Ok(CreateGroupEffects { group_id, effects })
    }

    pub fn abort_prepared_founding_create(
        &self,
        prepared: SessionPreparedFoundingCreate,
        reason: &str,
    ) -> SessionResult<()> {
        Ok(self
            .engine
            .abort_prepared_founding_create(prepared, reason)?)
    }

    pub async fn send(&mut self, intent: SendIntent) -> SessionResult<SessionEffects> {
        tracing::debug!(
            target: TRACE_TARGET,
            method = "send",
            intent_kind = send_intent_kind(&intent),
            "sending local intent"
        );
        let result = self.run_engine_paused(|engine| engine.send(intent)).await?;
        tracing::debug!(
            target: TRACE_TARGET,
            method = "send",
            result_kind = send_result_kind(&result),
            "local intent accepted"
        );
        Ok(self.collect_effects(vec![result]))
    }

    pub async fn send_with_audit_context(
        &mut self,
        intent: SendIntent,
        context: AuditEventContext,
    ) -> SessionResult<SessionEffects> {
        tracing::debug!(
            target: TRACE_TARGET,
            method = "send_with_audit_context",
            intent_kind = send_intent_kind(&intent),
            "sending local intent"
        );
        let result = self
            .run_engine_paused(|engine| engine.send_with_audit_context(intent, Some(context)))
            .await?;
        tracing::debug!(
            target: TRACE_TARGET,
            method = "send_with_audit_context",
            result_kind = send_result_kind(&result),
            "local intent accepted"
        );
        Ok(self.collect_effects(vec![result]))
    }

    /// Send a group change requested by the host using an explicit outbound
    /// ratchet-tree delivery mode (`Inline` or `ExternalReference`).
    pub async fn send_host_change_with_ratchet_tree_mode_and_audit_context(
        &mut self,
        intent: SendIntent,
        ratchet_tree_mode: OutboundRatchetTreeMode,
        context: AuditEventContext,
    ) -> SessionResult<SessionEffects> {
        tracing::debug!(
            target: TRACE_TARGET,
            method = "send_host_change_with_audit_context",
            intent_kind = send_intent_kind(&intent),
            "sending host group change"
        );
        let result = self
            .run_engine_paused(|engine| {
                engine.send_host_change_with_ratchet_tree_mode_and_audit_context(
                    intent,
                    ratchet_tree_mode,
                    Some(context),
                )
            })
            .await?;
        tracing::debug!(
            target: TRACE_TARGET,
            method = "send_host_change_with_audit_context",
            result_kind = send_result_kind(&result),
            "host group change accepted"
        );
        Ok(self.collect_effects(vec![result]))
    }

    /// Activate `marmot.member.account-identity-proof.v3` (`0x8011`) on an
    /// existing current-profile group once every surviving leaf carries valid `0x8011`.
    pub async fn enable_account_identity_proof_v3_with_audit_context(
        &mut self,
        group_id: &GroupId,
        drop_v2: bool,
        context: Option<AuditEventContext>,
    ) -> SessionResult<SessionEffects> {
        let result = self
            .run_engine_paused(|engine| {
                engine
                    .enable_account_identity_proof_v3_with_audit_context(group_id, drop_v2, context)
            })
            .await?;
        Ok(self.collect_effects(vec![result]))
    }

    pub async fn queue_app_message_with_audit_context(
        &mut self,
        group_id: GroupId,
        payload: Vec<u8>,
        only_to_members: Option<Vec<MemberId>>,
        context: AuditEventContext,
    ) -> SessionResult<SessionEffects> {
        tracing::debug!(
            target: TRACE_TARGET,
            method = "queue_app_message_with_audit_context",
            "durably queueing local application-message intent"
        );
        let result = self
            .run_engine_paused(|engine| {
                engine.queue_app_message_with_audit_context(
                    group_id,
                    payload,
                    only_to_members,
                    Some(context),
                )
            })
            .await?;
        Ok(self.collect_effects(vec![result]))
    }

    #[cfg(any(test, feature = "test-support"))]
    pub async fn ingest(&mut self, msg: TransportMessage) -> SessionResult<IngestEffects> {
        tracing::debug!(
            target: TRACE_TARGET,
            method = "ingest",
            "ingesting transport message"
        );
        let _selection = self.pause_welcome_publishes().await;
        let outcome = match self.engine.begin_ingest_with_audit_context(&msg, None) {
            Ok(AuditedIngest::InboxSealed(pending)) => {
                let unsealed = self.sealer.unseal(&msg).await;
                self.engine
                    .ingest_unsealed_with_audit_context(pending, unsealed)
            }
            Ok(AuditedIngest::Complete(outcome)) => Ok(outcome),
            Err(error) => Err(error),
        };
        self.refresh_welcome_holds();
        let outcome = outcome?;
        let left_object_unpersisted = self.engine.last_ingest_left_object_unpersisted();
        tracing::debug!(
            target: TRACE_TARGET,
            method = "ingest",
            outcome_kind = ingest_outcome_kind(&outcome),
            "transport message ingested"
        );
        Ok(self.ingest_effects(outcome, left_object_unpersisted))
    }

    fn ingest_effects(
        &mut self,
        outcome: IngestOutcome,
        left_object_unpersisted: bool,
    ) -> IngestEffects {
        let valid_proposal_groups = self.engine.drain_valid_proposal_groups();
        let effects = self.collect_effects(vec![]);
        IngestEffects {
            outcome,
            left_object_unpersisted,
            effects,
            valid_proposal_groups,
            deferred_ratchet_tree_welcome: None,
        }
    }

    /// Ingest without taking ownership of the delivery or copying its wire payload.
    /// The transport owner may release the frame after successful acknowledgement.
    pub async fn ingest_delivery(
        &mut self,
        delivery: &TransportDelivery,
    ) -> SessionResult<IngestEffects> {
        tracing::debug!(
            target: TRACE_TARGET,
            method = "ingest_delivery",
            "ingesting transport delivery"
        );
        let transport_context = audit_transport_context(delivery.source.clone());
        let _selection = self.pause_welcome_publishes().await;
        let block_in_place = self.block_in_place_on_multi_thread;
        let outcome = run_blocking_in_place(block_in_place, || {
            self.engine
                .begin_ingest_with_audit_context(&delivery.message, Some(transport_context))
        });
        let outcome = match outcome {
            Ok(AuditedIngest::InboxSealed(pending)) => {
                let unsealed = self.sealer.unseal(&delivery.message).await;
                if matches!(
                    &unsealed,
                    Ok(cgka_traits::ingest::PeeledMessage {
                        content: cgka_traits::ingest::PeeledContent::Welcome {
                            ratchet_tree_reference: Some(_),
                            ..
                        },
                        ..
                    })
                ) {
                    drop(pending);
                    let peeled = unsealed.expect("matched Ok above");
                    self.refresh_welcome_holds();
                    tracing::debug!(
                        target: TRACE_TARGET,
                        method = "ingest_delivery",
                        "deferring external ratchet-tree Welcome delivery for off-worker fetch"
                    );
                    return Ok(IngestEffects::unpersisted(
                        IngestOutcome::InboxSealed,
                        Some(peeled),
                    ));
                }
                run_blocking_in_place(block_in_place, || {
                    self.engine
                        .ingest_unsealed_with_audit_context(pending, unsealed)
                })
            }
            Ok(AuditedIngest::Complete(outcome)) => Ok(outcome),
            Err(error) => Err(error),
        };
        self.refresh_welcome_holds();
        let outcome = outcome?;
        if matches!(&outcome, IngestOutcome::GroupRecovery { .. }) {
            return Ok(IngestEffects::unpersisted(outcome, None));
        }
        let left_object_unpersisted = self.engine.last_ingest_left_object_unpersisted();
        tracing::debug!(
            target: TRACE_TARGET,
            method = "ingest_delivery",
            outcome_kind = ingest_outcome_kind(&outcome),
            "transport delivery ingested"
        );
        Ok(self.ingest_effects(outcome, left_object_unpersisted))
    }

    /// Perform non-consuming pre-fetch Welcome inspection under Rules R1, R9,
    /// and R11 (`features/ratchet-tree-reference.md`).
    pub fn inspect_welcome_for_ratchet_tree_fetch(
        &self,
        msg: &TransportMessage,
        peeled: &cgka_traits::ingest::PeeledMessage,
    ) -> SessionResult<RatchetTreeFetchInspection> {
        Ok(self
            .engine
            .inspect_welcome_for_ratchet_tree_fetch(msg, peeled)?)
    }

    /// Non-consuming pre-fetch inspection for a stored rejoin Welcome offer
    /// whose wrapper delivery is already recorded as seen in `cgka_messages`.
    pub fn inspect_rejoin_welcome_for_ratchet_tree_fetch(
        &self,
        msg: &TransportMessage,
        peeled: &cgka_traits::ingest::PeeledMessage,
    ) -> SessionResult<RatchetTreeFetchInspection> {
        Ok(self
            .engine
            .inspect_rejoin_welcome_for_ratchet_tree_fetch(msg, peeled)?)
    }

    /// Non-consuming pre-fetch inspection for a `SiblingWelcomeV4` admitted
    /// from the trusted device group.
    pub fn inspect_sibling_welcome_for_ratchet_tree_fetch(
        &self,
        message_id: &MessageId,
        welcome: &SiblingWelcome,
        created_at: Option<Timestamp>,
    ) -> SessionResult<RatchetTreeFetchInspection> {
        Ok(self
            .engine
            .inspect_sibling_welcome_for_ratchet_tree_fetch(message_id, welcome, created_at)?)
    }

    /// Finish ingesting an unsealed external-tree Welcome once the verified
    /// TLS ratchet tree is in hand.
    pub async fn ingest_unsealed_welcome_with_ratchet_tree(
        &mut self,
        msg: TransportMessage,
        peeled: cgka_traits::ingest::PeeledMessage,
        ratchet_tree: Option<&[u8]>,
    ) -> SessionResult<IngestEffects> {
        let outcome = self
            .run_engine_paused(|engine| {
                engine.ingest_unsealed_with_ratchet_tree(msg, Ok(peeled), ratchet_tree)
            })
            .await?;
        let left_object_unpersisted = self.engine.last_ingest_left_object_unpersisted();
        Ok(self.ingest_effects(outcome, left_object_unpersisted))
    }

    /// Settle a rejected external-tree Welcome delivery (wrapper marker only,
    /// leaving Welcome content and KeyPackages untouched per Rule R4).
    pub async fn settle_rejected_welcome_delivery(
        &mut self,
        msg: &TransportMessage,
        peeled: Option<&cgka_traits::ingest::PeeledMessage>,
        error: EngineError,
    ) -> SessionResult<IngestEffects> {
        let outcome = self
            .run_engine_paused(|engine| engine.settle_rejected_welcome_delivery(msg, peeled, error))
            .await?;
        let left_object_unpersisted = self.engine.last_ingest_left_object_unpersisted();
        Ok(self.ingest_effects(outcome, left_object_unpersisted))
    }

    /// Join a chat from an admitted `SiblingWelcomeV4` using an optional
    /// verified caller-supplied TLS ratchet tree.
    pub async fn join_sibling_welcome_with_ratchet_tree(
        &mut self,
        message_id: &MessageId,
        welcome: &SiblingWelcome,
        created_at: Option<Timestamp>,
        ratchet_tree: Option<&[u8]>,
    ) -> SessionResult<SiblingWelcomeJoin> {
        Ok(self
            .run_engine_paused(|engine| {
                engine.join_sibling_welcome_with_ratchet_tree(
                    message_id,
                    welcome,
                    created_at,
                    ratchet_tree,
                )
            })
            .await?)
    }

    /// Settle a rejected `SiblingWelcomeV4` delivery, marking only its wrapper.
    pub async fn settle_rejected_sibling_welcome(
        &mut self,
        message_id: &MessageId,
        error: EngineError,
    ) -> SessionResult<SiblingWelcomeJoin> {
        Ok(self
            .run_engine_paused(|engine| engine.settle_rejected_sibling_welcome(message_id, error))
            .await?)
    }

    /// Join a chat from a sibling Welcome the caller admitted from the
    /// trusted device group. Its events wait for the next drain, as a
    /// confirmed rejoin's do. See [`cgka_engine::Engine::join_sibling_welcome`].
    pub async fn join_sibling_welcome(
        &mut self,
        message_id: &MessageId,
        welcome: &SiblingWelcome,
        created_at: Option<Timestamp>,
    ) -> SessionResult<SiblingWelcomeJoin> {
        let outcome = self
            .run_engine_paused(|engine| {
                engine.join_sibling_welcome(message_id, welcome, created_at)
            })
            .await?;
        tracing::debug!(
            target: TRACE_TARGET,
            method = "join_sibling_welcome",
            outcome_kind = match &outcome {
                SiblingWelcomeJoin::Settled(outcome) => ingest_outcome_kind(outcome),
                SiblingWelcomeJoin::Held { .. } => "held",
            },
            "sibling Welcome ingested"
        );
        Ok(outcome)
    }

    pub(crate) fn put_observed_outbound_fanout(
        &self,
        fanout: &mut cgka_traits::OutboundFanout,
        now_ms: u64,
    ) -> SessionResult<()> {
        if let Some(group_id) = fanout.group_id() {
            self.engine.check_group_live(group_id)?;
        }
        Ok(self.storage.put_observed_outbound_fanout(fanout, now_ms)?)
    }

    /// See [`cgka_engine::Engine::owed_sibling_welcomes`].
    pub fn owed_sibling_welcomes(&self, now: Timestamp) -> SessionResult<Vec<OwedSiblingWelcome>> {
        Ok(self.engine.owed_sibling_welcomes(now)?)
    }

    /// See [`cgka_engine::Engine::owed_sibling_delivery`].
    pub fn owed_sibling_delivery(
        &self,
        id: &MessageId,
        now: Timestamp,
    ) -> SessionResult<Option<OwedSiblingWelcome>> {
        Ok(self.engine.owed_sibling_delivery(id, now)?)
    }

    /// See [`cgka_engine::Engine::peek_owed_sibling_welcomes`].
    pub fn peek_owed_sibling_welcomes(
        &self,
        now: Timestamp,
    ) -> SessionResult<cgka_engine::OwedSiblingWelcomePeek> {
        Ok(self.engine.peek_owed_sibling_welcomes(now)?)
    }

    /// See [`cgka_engine::Engine::rearm_sibling_welcome`]. Frozen targets of
    /// the old carrier must settle before another carrier can be prepared.
    pub fn rearm_sibling_welcome(
        &self,
        id: &MessageId,
        carrier: &[u8],
        now: Timestamp,
        roster: &DeviceRosterV1,
    ) -> SessionResult<cgka_engine::SiblingWelcomeResendOutcome> {
        if self.sibling_welcome_carrier_in_flight(carrier)? {
            return Ok(cgka_engine::SiblingWelcomeResendOutcome::Held);
        }
        Ok(self
            .engine
            .rearm_sibling_welcome(id, carrier, now, roster)?)
    }

    /// Inspect terminal/expired retained repair work without preparing a carrier.
    pub fn sibling_welcome_resend_has_ended(
        &self,
        id: &MessageId,
        now: Timestamp,
    ) -> SessionResult<bool> {
        Ok(self.engine.sibling_welcome_resend_has_ended(id, now)?)
    }

    /// See [`cgka_engine::Engine::carried_sibling_welcomes`].
    pub fn carried_sibling_welcomes(&self) -> SessionResult<Vec<(MessageId, Vec<u8>)>> {
        Ok(self.engine.carried_sibling_welcomes()?)
    }

    /// See [`cgka_engine::Engine::carried_sibling_welcomes_for_carriers`].
    pub fn carried_sibling_welcomes_for_carriers(
        &self,
        carriers: &[&[u8]],
    ) -> SessionResult<Vec<(MessageId, Vec<u8>)>> {
        Ok(self
            .engine
            .carried_sibling_welcomes_for_carriers(carriers)?)
    }

    /// Reserve a generated carrier's actual timestamp and attach its engine
    /// association on the session connection, before external publication.
    pub fn reserve_sibling_welcome_carrier(
        &self,
        owed: &OwedSiblingWelcome,
        device_group: &GroupId,
        target: &cgka_traits::app_components::DeviceSlotId,
        carrier: &[u8],
        created_at: u64,
    ) -> SessionResult<bool> {
        self.storage.reserve_sibling_welcome_carrier(
            &owed.id,
            device_group,
            target,
            carrier,
            created_at,
            || Ok(self.engine.carry_sibling_welcome(owed, carrier)?),
        )
    }

    /// See [`cgka_engine::Engine::carry_sibling_welcome`].
    pub fn carry_sibling_welcome(
        &self,
        owed: &OwedSiblingWelcome,
        carrier: &[u8],
    ) -> SessionResult<bool> {
        Ok(self.engine.carry_sibling_welcome(owed, carrier)?)
    }

    /// See [`cgka_engine::Engine::sibling_welcome_delivered`].
    pub fn sibling_welcome_delivered(&self, id: &MessageId, carrier: &[u8]) -> SessionResult<bool> {
        Ok(self.engine.sibling_welcome_delivered(id, carrier)?)
    }

    /// See [`cgka_engine::Engine::sibling_welcome_send_failed`].
    pub fn sibling_welcome_send_failed(
        &self,
        id: &MessageId,
        carrier: &[u8],
    ) -> SessionResult<bool> {
        Ok(self.engine.sibling_welcome_send_failed(id, carrier)?)
    }

    pub fn evaluate_sibling_recovery_probe(
        &self,
        group_id: &GroupId,
        roster: &DeviceRosterV1,
        requester_slot: DeviceSlotId,
        probe: &SiblingRecoveryProbe,
    ) -> SessionResult<SiblingRecoveryProbeEvaluation> {
        Ok(self
            .engine
            .evaluate_sibling_recovery_probe(group_id, roster, requester_slot, probe)?)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "coordinator grant staging mirrors Engine::stage_sibling_recovery_grant"
    )]
    pub(crate) async fn stage_sibling_recovery_grant(
        &mut self,
        group_id: &GroupId,
        roster: &DeviceRosterV1,
        requester_slot: DeviceSlotId,
        probe_tip: Option<SiblingRecoveryProbeTip>,
        offer_corroborated: bool,
        grant: &SiblingRecoveryGrant,
        ratchet_tree_mode: OutboundRatchetTreeMode,
    ) -> SessionResult<SessionSiblingRecoveryStageOutcome> {
        let outcome = self
            .run_engine_paused(|engine| {
                engine.stage_sibling_recovery_grant(
                    group_id,
                    roster,
                    requester_slot,
                    probe_tip,
                    offer_corroborated,
                    grant,
                    ratchet_tree_mode,
                )
            })
            .await?;
        Ok(match outcome {
            SiblingRecoveryStageOutcome::Staged(send_result) => {
                SessionSiblingRecoveryStageOutcome::Staged(Box::new(
                    self.collect_effects(vec![*send_result]),
                ))
            }
            SiblingRecoveryStageOutcome::AlreadyConverged => {
                SessionSiblingRecoveryStageOutcome::AlreadyConverged
            }
            SiblingRecoveryStageOutcome::CorroborationLost => {
                SessionSiblingRecoveryStageOutcome::CorroborationLost
            }
            SiblingRecoveryStageOutcome::Ineligible(reason) => {
                SessionSiblingRecoveryStageOutcome::Ineligible(reason)
            }
        })
    }

    /// Byte length of the staged inline `kind 479` `RecoveryWelcome` JSON row
    /// produced by `commit_id`, for Policy A size evaluation.
    pub(crate) fn staged_sibling_recovery_welcome_bytes(
        &self,
        group_id: &GroupId,
        commit_id: &MessageId,
        now: Timestamp,
    ) -> SessionResult<Option<usize>> {
        let rows = self.storage.list_openmls_messages_in_states(
            group_id,
            &[cgka_traits::MessageState::Sent],
            EpochId(0),
            cgka_traits::storage::OpenMlsContentFilter::NoOpenMlsMessage,
        )?;
        for row in rows {
            if let Ok(cgka_traits::message::StoredMessagePayload::StagedSiblingRecoveryWelcome {
                recovery_welcome,
                origin_commit_id,
                ..
            }) = cgka_traits::message::StoredMessagePayload::decode(&row.payload)
                && &origin_commit_id == commit_id
            {
                if let Some(blob) =
                    cgka_traits::RatchetTreeCustodyStorage::find_outbound_ratchet_tree_blob_by_commit(
                        &self.storage,
                        group_id,
                        commit_id,
                    )?
                    && !blob.locators.is_empty()
                    && let Ok(recovery_json) = std::str::from_utf8(&recovery_welcome)
                    && let Ok(mut decoded) =
                        cgka_engine::SiblingRecoveryMessage::decode(recovery_json)
                    && let cgka_engine::SiblingRecoveryMessage::RecoveryWelcome(ref mut rw) =
                        decoded
                {
                    let until = now.0.saturating_add(
                        cgka_traits::ratchet_tree_reference::RatchetTreeCustodyPolicy::default()
                            .retention_secs,
                    );
                    rw.ratchet_tree = Some(blob.to_reference(until).map_err(|error| {
                        SessionError::Engine(cgka_traits::error::EngineError::Backend(error.into()))
                    })?);
                    let encoded = decoded.encode().map_err(SessionError::Engine)?;
                    return Ok(Some(encoded.len()));
                }
                return Ok(Some(recovery_welcome.len()));
            }
        }
        Ok(None)
    }

    pub(crate) fn staged_sibling_recovery_welcome_expired(
        &self,
        group_id: &GroupId,
        commit_id: &MessageId,
        now: Timestamp,
    ) -> SessionResult<bool> {
        Ok(self
            .engine
            .staged_sibling_recovery_welcome_expired(group_id, commit_id, now)?)
    }

    pub fn owed_sibling_recovery_welcomes(
        &self,
        now: Timestamp,
    ) -> SessionResult<Vec<OwedSiblingWelcome>> {
        Ok(self.engine.owed_sibling_recovery_welcomes(now)?)
    }

    pub fn carried_sibling_recovery_welcomes_for_carriers(
        &self,
        carriers: &[&[u8]],
    ) -> SessionResult<Vec<(MessageId, Vec<u8>)>> {
        Ok(self
            .engine
            .carried_sibling_recovery_welcomes_for_carriers(carriers)?)
    }

    /// See [`cgka_engine::Engine::rearm_sibling_recovery_welcome`]. Frozen
    /// targets of the old carrier must settle before another carrier can be
    /// prepared.
    pub fn rearm_sibling_recovery_welcome(
        &self,
        id: &MessageId,
        carrier: &[u8],
        now: Timestamp,
        roster: &DeviceRosterV1,
    ) -> SessionResult<cgka_engine::SiblingWelcomeResendOutcome> {
        if self.sibling_welcome_carrier_in_flight(carrier)? {
            return Ok(cgka_engine::SiblingWelcomeResendOutcome::Held);
        }
        Ok(self
            .engine
            .rearm_sibling_recovery_welcome(id, carrier, now, roster)?)
    }

    /// Inspect terminal/expired retained `kind 479` `recovery_welcome` resend
    /// state without preparing a carrier.
    pub fn sibling_recovery_welcome_resend_has_ended(
        &self,
        id: &MessageId,
        now: Timestamp,
    ) -> SessionResult<bool> {
        Ok(self
            .engine
            .sibling_recovery_welcome_resend_has_ended(id, now)?)
    }

    /// Reserve a generated `kind 479` `recovery_welcome` carrier's timestamp
    /// and attach its engine association on the session connection before
    /// external publication (reusing the durable resend-tracking table).
    pub fn reserve_sibling_recovery_welcome_carrier(
        &self,
        owed: &OwedSiblingWelcome,
        device_group: &GroupId,
        target: &DeviceSlotId,
        carrier: &[u8],
        created_at: u64,
    ) -> SessionResult<bool> {
        self.engine.check_group_live(device_group)?;
        self.storage.reserve_sibling_welcome_carrier(
            &owed.id,
            device_group,
            target,
            carrier,
            created_at,
            || Ok(self.engine.carry_sibling_recovery_welcome(owed, carrier)?),
        )
    }

    pub fn carry_sibling_recovery_welcome(
        &self,
        owed: &OwedSiblingWelcome,
        carrier: &[u8],
    ) -> SessionResult<bool> {
        Ok(self.engine.carry_sibling_recovery_welcome(owed, carrier)?)
    }

    pub fn sibling_recovery_welcome_delivered(
        &self,
        id: &MessageId,
        carrier: &[u8],
    ) -> SessionResult<bool> {
        Ok(self
            .engine
            .sibling_recovery_welcome_delivered(id, carrier)?)
    }

    pub fn sibling_recovery_welcome_send_failed(
        &self,
        id: &MessageId,
        carrier: &[u8],
    ) -> SessionResult<bool> {
        Ok(self
            .engine
            .sibling_recovery_welcome_send_failed(id, carrier)?)
    }

    pub fn build_sibling_recovery_probe(
        &self,
        group_id: &GroupId,
        request_id: [u8; 32],
        expires_at: u64,
    ) -> SessionResult<(SiblingRecoveryMessage, [u8; 32], [u8; 32])> {
        Ok(self
            .engine
            .build_sibling_recovery_probe(group_id, request_id, expires_at)?)
    }

    pub fn issue_sibling_recovery_key_package(
        &mut self,
        group_id: &GroupId,
        coordinator_slot: &DeviceSlotId,
        retain_signer: bool,
    ) -> SessionResult<(KeyPackage, Vec<u8>)> {
        Ok(self.engine.issue_sibling_recovery_key_package(
            group_id,
            coordinator_slot,
            retain_signer,
        )?)
    }

    pub fn abandon_sibling_recovery_key_package(
        &mut self,
        group_id: &GroupId,
        key_package_ref: &[u8],
    ) -> SessionResult<bool> {
        Ok(self
            .engine
            .abandon_sibling_recovery_key_package(group_id, key_package_ref)?)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "grant signing mirrors Engine::sign_sibling_recovery_grant"
    )]
    pub fn sign_sibling_recovery_grant(
        &self,
        group_id: &GroupId,
        coordinator_slot: DeviceSlotId,
        coordinator_key_hash: [u8; 32],
        request_id: [u8; 32],
        expires_at: u64,
        expected_local_state_token: &[u8; 32],
        key_package: &KeyPackage,
        options: SiblingRecoveryGrantOptions,
    ) -> SessionResult<SiblingRecoveryMessage> {
        Ok(self.engine.sign_sibling_recovery_grant(
            group_id,
            coordinator_slot,
            coordinator_key_hash,
            request_id,
            expires_at,
            expected_local_state_token,
            key_package,
            options,
        )?)
    }

    pub fn active_sibling_recovery_grant(
        &self,
        group_id: &GroupId,
    ) -> SessionResult<Option<ActiveSiblingRecoveryGrant>> {
        Ok(self.engine.active_sibling_recovery_grant(group_id)?)
    }

    pub fn cancel_sibling_recovery_grant(&mut self, group_id: &GroupId) -> SessionResult<bool> {
        Ok(self.engine.cancel_sibling_recovery_grant(group_id)?)
    }

    pub fn discard_sibling_recovery_grant(&mut self, group_id: &GroupId) -> SessionResult<bool> {
        Ok(self.engine.discard_sibling_recovery_grant(group_id)?)
    }

    pub fn invalidate_sibling_recovery_probe_baseline(
        &mut self,
        group_id: &GroupId,
    ) -> SessionResult<bool> {
        Ok(self
            .engine
            .invalidate_sibling_recovery_probe_baseline(group_id)?)
    }

    pub fn clear_sibling_recovery_matching_welcome_observed(
        &mut self,
        group_id: &GroupId,
        request_id: &[u8; 32],
    ) -> SessionResult<bool> {
        Ok(self
            .engine
            .clear_sibling_recovery_matching_welcome_observed(group_id, request_id)?)
    }

    pub fn sibling_recovery_usable_copy_is_clean(&self, group_id: &GroupId) -> SessionResult<bool> {
        Ok(self
            .engine
            .sibling_recovery_usable_copy_is_clean(group_id)?)
    }

    pub fn resume_sibling_recovery_grant(
        &self,
        group_id: &GroupId,
        request_id: &[u8; 32],
    ) -> SessionResult<Option<(SiblingRecoveryMessage, ActiveSiblingRecoveryGrant)>> {
        Ok(self
            .engine
            .resume_sibling_recovery_grant(group_id, request_id)?)
    }

    pub fn discard_withdrawn_sibling_recovery_welcome_carrier(
        &mut self,
        carrier_message_id: &MessageId,
    ) -> SessionResult<bool> {
        Ok(self
            .engine
            .discard_withdrawn_sibling_recovery_welcome_carrier(carrier_message_id)?)
    }

    pub fn inspect_sibling_recovery_welcome_for_ratchet_tree_fetch(
        &mut self,
        message_id: &MessageId,
        sender_slot: DeviceSlotId,
        welcome_envelope: &SiblingRecoveryMessage,
        expected_grant: &ExpectedSiblingRecoveryGrant,
        created_at: Option<Timestamp>,
    ) -> SessionResult<RatchetTreeFetchInspection> {
        Ok(self
            .engine
            .inspect_sibling_recovery_welcome_for_ratchet_tree_fetch(
                message_id,
                sender_slot,
                welcome_envelope,
                expected_grant,
                created_at,
            )?)
    }

    pub async fn join_sibling_recovery_welcome(
        &mut self,
        message_id: &MessageId,
        sender_slot: DeviceSlotId,
        welcome_envelope: &SiblingRecoveryMessage,
        expected_grant: &ExpectedSiblingRecoveryGrant,
        ratchet_tree: Option<&[u8]>,
        created_at: Option<Timestamp>,
    ) -> SessionResult<SiblingRecoveryJoinOutcome> {
        Ok(self
            .run_engine_paused(|engine| {
                engine.join_sibling_recovery_welcome(
                    message_id,
                    sender_slot,
                    welcome_envelope,
                    expected_grant,
                    ratchet_tree,
                    created_at,
                )
            })
            .await?)
    }

    pub fn retire_expired_sibling_recovery_offers(&mut self) -> SessionResult<Vec<GroupId>> {
        Ok(self.engine.retire_expired_sibling_recovery_offers()?)
    }

    pub fn estimate_inline_sibling_recovery_welcome_bytes(
        &self,
        group_id: &GroupId,
    ) -> SessionResult<usize> {
        Ok(self
            .engine
            .estimate_inline_sibling_recovery_welcome_bytes(group_id)?)
    }

    pub fn sibling_recovery_request_installed(
        &self,
        group_id: &GroupId,
        request_id: &[u8; 32],
    ) -> SessionResult<bool> {
        Ok(self
            .engine
            .sibling_recovery_request_installed(group_id, request_id)?)
    }

    pub fn is_sibling_recovery_probe_eligible(&self, group_id: &GroupId) -> bool {
        self.engine.is_sibling_recovery_probe_eligible(group_id)
    }

    pub fn group_requires_account_devices(&self, group_id: &GroupId) -> SessionResult<bool> {
        let record = self.group_record(group_id)?;
        Ok(record
            .required_capabilities
            .app_components
            .contains(cgka_traits::app_components::ACCOUNT_DEVICES_COMPONENT_ID))
    }

    /// A carrier's durable retry survives hydration deferral too. Read the
    /// account-owned fanout records directly rather than the live-group view.
    pub(crate) fn sibling_welcome_carrier_in_flight(&self, carrier: &[u8]) -> SessionResult<bool> {
        let carrier_hex = hex::encode(carrier);
        Ok(self
            .storage
            .outbound_fanouts_for_app_event(&carrier_hex)?
            .iter()
            .any(|fanout| {
                let outcome = fanout.outcome();
                outcome.outstanding_targets > 0 || outcome.accepted_targets > 0
            }))
    }

    #[cfg(feature = "test-support")]
    pub async fn advance_convergence(
        &mut self,
        group_id: &GroupId,
    ) -> SessionResult<SessionEffects> {
        self.advance_convergence_with_outbound_gate(group_id, || true)
            .await
    }

    /// Advance convergence while rechecking `allow_outbound` after acquiring
    /// the Welcome-selection fence so a yield/cancellation arriving while
    /// waiting on the fence settles inbound inputs without starting a new
    /// queued outbound drain (mdk#5128).
    pub(crate) async fn advance_convergence_with_outbound_gate(
        &mut self,
        group_id: &GroupId,
        allow_outbound: impl FnOnce() -> bool,
    ) -> SessionResult<SessionEffects> {
        tracing::debug!(
            target: TRACE_TARGET,
            method = "advance_convergence",
            "advancing convergence"
        );
        let block_in_place = self.block_in_place_on_multi_thread;
        let results = self
            .run_engine_paused(|engine| {
                if allow_outbound() {
                    run_blocking_in_place(block_in_place, || engine.advance_convergence(group_id))
                } else {
                    run_blocking_in_place(block_in_place, || {
                        engine.advance_convergence_inputs(group_id)
                    })
                    .map(|_| Vec::new())
                }
            })
            .await?;
        tracing::debug!(
            target: TRACE_TARGET,
            method = "advance_convergence",
            result_count = results.len(),
            "convergence advanced"
        );
        Ok(self.collect_effects(results))
    }

    /// Settle retained convergence inputs without draining queued outbound
    /// intents.
    ///
    /// A host uses this narrower operation when an older durable transport
    /// fanout still blocks newer user-authored sends. Protocol settlement,
    /// epoch progression, and fork healing remain live while queued outbound
    /// intents, pending disband work, and drain maintenance (including a due
    /// self-remove auto-commit) stay behind the fanout ordering barrier. That
    /// deferral can remain unbounded while the oldest fanout has an outstanding
    /// target.
    pub async fn advance_convergence_inputs(
        &mut self,
        group_id: &GroupId,
    ) -> SessionResult<SessionEffects> {
        tracing::debug!(
            target: TRACE_TARGET,
            method = "advance_convergence_inputs",
            "advancing convergence inputs without draining queued outbound intents"
        );
        let block_in_place = self.block_in_place_on_multi_thread;
        let settled = self
            .run_engine_paused(|engine| {
                run_blocking_in_place(block_in_place, || {
                    engine.advance_convergence_inputs(group_id)
                })
            })
            .await?;
        tracing::debug!(
            target: TRACE_TARGET,
            method = "advance_convergence_inputs",
            settled,
            "convergence inputs advanced"
        );
        Ok(self.collect_effects(Vec::new()))
    }

    pub fn has_pending_convergence_inputs(&self, group_id: &GroupId) -> SessionResult<bool> {
        Ok(self.engine.has_pending_convergence_inputs(group_id)?)
    }

    /// See `Engine::convergence_pass_parked` (mdk#2684).
    pub fn convergence_pass_parked(&self, group_id: &GroupId) -> SessionResult<bool> {
        Ok(self.engine.convergence_pass_parked(group_id)?)
    }

    /// See `Engine::retry_failed_convergence_pass` (mdk#2684).
    pub fn retry_failed_convergence_pass(&mut self, group_id: &GroupId) -> SessionResult<bool> {
        self.with_welcome_publishes_paused(|session| {
            Ok(session.engine.retry_failed_convergence_pass(group_id)?)
        })
    }

    /// See `Engine::is_queued_outbound_intent`.
    pub fn is_queued_outbound_intent(&self, intent: &QueuedIntentRef) -> SessionResult<bool> {
        Ok(self
            .engine
            .is_queued_outbound_intent(&intent.group_id, &intent.intent_id)?)
    }

    pub fn has_queued_outbound_intents(&self, group_id: &GroupId) -> SessionResult<bool> {
        Ok(self.engine.has_queued_outbound_intents(group_id)?)
    }

    /// Whether a new send to the group would join the queue behind another one;
    /// see [`cgka_engine::Engine::has_queued_intent_awaiting_preparation`].
    pub fn has_queued_intent_awaiting_preparation(
        &self,
        group_id: &GroupId,
    ) -> SessionResult<bool> {
        Ok(self
            .engine
            .has_queued_intent_awaiting_preparation(group_id)?)
    }

    pub fn prepare_convergence_cutoff_delay_ms(
        &mut self,
        group_id: &GroupId,
    ) -> SessionResult<Option<u64>> {
        self.with_welcome_publishes_paused(|session| {
            Ok(CgkaEngine::prepare_convergence_cutoff_delay_ms(
                &mut session.engine,
                group_id,
            )?)
        })
    }

    pub fn deferred_peel_cutoff_delay_ms(
        &mut self,
        group_id: &GroupId,
    ) -> SessionResult<Option<u64>> {
        Ok(self.engine.deferred_peel_cutoff_delay_ms(group_id)?)
    }

    /// See `Engine::reissue_superseded_own_commit` (mdk#1734).
    pub fn reissue_superseded_own_commit(
        &mut self,
        commit_id: &MessageId,
    ) -> SessionResult<Option<SupersededIntentReport>> {
        Ok(self.engine.reissue_superseded_own_commit(commit_id)?)
    }

    /// See `Engine::reissue_superseded_own_commits_from_state` (mdk#1734).
    pub fn reissue_superseded_own_commits_from_state(
        &mut self,
    ) -> SessionResult<Vec<SupersededIntentReport>> {
        Ok(self.engine.reissue_superseded_own_commits_from_state()?)
    }

    /// See `Engine::owes_superseded_own_commit_reissue`.
    pub fn owes_superseded_own_commit_reissue(&self, group_id: &GroupId) -> SessionResult<bool> {
        Ok(self.engine.owes_superseded_own_commit_reissue(group_id)?)
    }

    /// Whether any stored Welcome is a rejoin offer.
    pub fn has_rejoin_offers(&self) -> SessionResult<bool> {
        Ok(self.engine.has_rejoin_offers()?)
    }

    /// Whether any stored rejoin offer is actionable by automatic maintenance
    /// (`retry_rejoins_after_trusted_removal`).
    pub fn has_retryable_rejoin_offers(&self) -> SessionResult<bool> {
        Ok(self.engine.has_retryable_rejoin_offers()?)
    }

    pub async fn retry_rejoins_after_trusted_removal(&mut self) -> SessionResult<bool> {
        let _selection = self.pause_welcome_publishes().await;
        let result = self.retry_rejoins_unsealed().await;
        self.refresh_welcome_holds();
        Ok(result?)
    }

    /// Evaluate each stored rejoin offer after trusted removal or Unrecoverable
    /// repair, delegating external-tree resolution per delivery without mutating
    /// unrelated offers (`marmot-protocol/mdk#3516` Round 4 carry-over).
    pub async fn retry_rejoins_after_trusted_removal_with_ratchet_trees<E, F>(
        &mut self,
        mut resolve: F,
    ) -> Result<bool, E>
    where
        E: From<SessionError> + From<EngineError>,
        F: FnMut(
            &TransportMessage,
            &cgka_traits::ingest::PeeledMessage,
            Option<&RatchetTreeFetchInspection>,
        ) -> Result<RejoinRatchetTreeResolution, E>,
    {
        let _selection = self.pause_welcome_publishes().await;
        let result = async {
            let mut retry = self.engine.rejoin_retry()?;
            let mut joined = false;
            while let Some(offer) = retry.next_offer()? {
                let unsealed = match offer.peel_stored_sibling_recovery_welcome() {
                    Ok(Some(peeled)) => Ok(peeled),
                    Ok(None) => self.sealer.unseal(offer.welcome()).await,
                    Err(err) => Err(PeelerError::Malformed(err.to_string())),
                };
                match unsealed {
                    Ok(peeled) => {
                        let inspection = match &peeled.content {
                            cgka_traits::ingest::PeeledContent::Welcome {
                                ratchet_tree_reference: Some(_),
                                ..
                            } => Some(offer.inspect_for_ratchet_tree_fetch(&peeled)?),
                            _ => None,
                        };
                        match resolve(offer.welcome(), &peeled, inspection.as_ref())? {
                            RejoinRatchetTreeResolution::Inline => {
                                joined |= offer.apply(Ok(peeled))?;
                            }
                            RejoinRatchetTreeResolution::Ready(tree_bytes) => {
                                joined |=
                                    offer.apply_with_ratchet_tree(Ok(peeled), Some(&tree_bytes))?;
                            }
                            RejoinRatchetTreeResolution::HoldPending => {
                                offer.keep_pending();
                            }
                            RejoinRatchetTreeResolution::Retire => {
                                offer.retire_expired()?;
                            }
                            RejoinRatchetTreeResolution::RejectDeliveryOnly => {
                                offer.reject_delivery_only()?;
                            }
                        }
                    }
                    Err(err) => {
                        joined |= offer.apply(Err(err))?;
                    }
                }
            }
            Ok::<_, E>(joined)
        }
        .await;
        self.refresh_welcome_holds();
        result
    }

    async fn retry_rejoins_unsealed(&mut self) -> Result<bool, EngineError> {
        let mut retry = self.engine.rejoin_retry()?;
        let mut joined = false;
        while let Some(offer) = retry.next_offer()? {
            let unsealed = match offer.peel_stored_sibling_recovery_welcome() {
                Ok(Some(peeled)) => Ok(peeled),
                Ok(None) => self.sealer.unseal(offer.welcome()).await,
                Err(err) => Err(PeelerError::Malformed(err.to_string())),
            };
            joined |= offer.apply(unsealed)?;
        }
        Ok(joined)
    }

    pub fn pending_group_rejoins_for(
        &self,
        group_id: &GroupId,
    ) -> SessionResult<Vec<cgka_traits::welcome::PendingWelcome>> {
        Ok(self.engine.pending_group_rejoins_for(Some(group_id))?)
    }

    pub fn stored_rejoin_welcomes(
        &self,
    ) -> SessionResult<Vec<cgka_traits::welcome::PendingWelcome>> {
        Ok(self.engine.stored_rejoin_welcomes()?)
    }

    pub fn rejoin_offers(
        &self,
        candidates: Vec<cgka_traits::welcome::PendingWelcome>,
    ) -> cgka_engine::group_lifecycle::RejoinOffers {
        self.engine.rejoin_offers(candidates)
    }

    pub async fn confirm_group_rejoin(
        &mut self,
        welcome_id: &MessageId,
        token: &[u8],
    ) -> SessionResult<GroupId> {
        let _selection = self.pause_welcome_publishes().await;
        let result = self.confirm_rejoin_unsealed(welcome_id, token).await;
        self.refresh_welcome_holds();
        Ok(result?)
    }

    async fn unseal_stored_rejoin_welcome(
        &self,
        welcome: &TransportMessage,
    ) -> Result<cgka_traits::ingest::PeeledMessage, EngineError> {
        if let Some(peeled) = self.engine.peel_stored_sibling_recovery_welcome(welcome)? {
            return Ok(peeled);
        }
        self.sealer
            .unseal(welcome)
            .await
            .map_err(EngineError::Peeler)
    }

    /// Unseal the stored rejoin offer `welcome_id` for `token` so the caller
    /// can inspect and resolve any external `RatchetTreeReference` before calling
    /// [`Self::confirm_group_rejoin_with_ratchet_tree`].
    pub async fn prepare_confirm_group_rejoin(
        &self,
        welcome_id: &MessageId,
        token: &[u8],
    ) -> SessionResult<(TransportMessage, cgka_traits::ingest::PeeledMessage)> {
        let welcome = self.engine.stored_welcome(welcome_id, token)?;
        let peeled = self.unseal_stored_rejoin_welcome(&welcome).await?;
        Ok((welcome, peeled))
    }

    /// Complete an explicit recipient-confirmed rejoin using the pre-unsealed
    /// delivery and optional verified TLS ratchet tree.
    pub async fn confirm_group_rejoin_with_ratchet_tree(
        &mut self,
        welcome_id: &MessageId,
        token: &[u8],
        peeled: cgka_traits::ingest::PeeledMessage,
        ratchet_tree: Option<&[u8]>,
    ) -> SessionResult<GroupId> {
        Ok(self
            .run_engine_paused(|engine| {
                engine.confirm_group_rejoin_with_ratchet_tree(
                    welcome_id,
                    token,
                    peeled,
                    ratchet_tree,
                )
            })
            .await?)
    }

    /// Retire an expired external-tree rejoin offer without recording a content
    /// or wrapper validity claim.
    pub fn retire_expired_rejoin_offer(&mut self, welcome_id: &MessageId) -> SessionResult<()> {
        Ok(self.engine.retire_expired_rejoin_offer(welcome_id)?)
    }

    /// Reject ONLY the delivery wrapper of a stored external-tree rejoin offer
    /// after reference verification failure (Rule R4).
    pub fn reject_rejoin_offer_delivery_only(
        &mut self,
        welcome_id: &MessageId,
    ) -> SessionResult<()> {
        Ok(self.engine.reject_rejoin_offer_delivery_only(welcome_id)?)
    }

    async fn confirm_rejoin_unsealed(
        &mut self,
        welcome_id: &MessageId,
        token: &[u8],
    ) -> Result<GroupId, EngineError> {
        let welcome = self.engine.stored_welcome(welcome_id, token)?;
        let unsealed = self.unseal_stored_rejoin_welcome(&welcome).await?;
        self.engine
            .confirm_group_rejoin(welcome_id, token, unsealed)
    }

    pub fn decline_group_rejoin(&mut self, welcome_id: &MessageId) -> SessionResult<()> {
        Ok(self.engine.decline_group_rejoin(welcome_id)?)
    }

    pub fn reinvite_recovery_records(
        &self,
    ) -> SessionResult<Vec<cgka_traits::storage::OwnCommitIntent>> {
        Ok(self.engine.reinvite_recovery_records()?)
    }

    pub fn pending_reinvites(&self) -> SessionResult<Vec<cgka_traits::storage::OwnCommitIntent>> {
        Ok(self.engine.pending_reinvites()?)
    }

    pub fn reserve_reinvite_lookup(
        &mut self,
        commit_id: &MessageId,
        now_ms: u64,
    ) -> SessionResult<bool> {
        Ok(self.engine.reserve_reinvite_lookup(commit_id, now_ms)?)
    }

    pub fn reissue_invite_with_key_packages(
        &mut self,
        commit_id: &MessageId,
        packages: Vec<KeyPackage>,
    ) -> SessionResult<Option<SupersededIntentReport>> {
        Ok(self
            .engine
            .reissue_invite_with_key_packages(commit_id, packages)?)
    }

    /// See `Engine::leave_redrive_delay_ms`.
    pub fn leave_redrive_delay_ms(&mut self, group_id: &GroupId) -> SessionResult<Option<u64>> {
        Ok(self.engine.leave_redrive_delay_ms(group_id)?)
    }

    /// See `Engine::leave_proposal_refused`.
    pub(crate) fn leave_proposal_refused(
        &mut self,
        message_id: &MessageId,
    ) -> SessionResult<Option<GroupId>> {
        Ok(self.engine.leave_proposal_refused(message_id)?)
    }

    /// See `Engine::cancel_leave`.
    pub fn cancel_leave(&mut self, group_id: &GroupId) -> SessionResult<()> {
        self.with_welcome_publishes_paused(|session| Ok(session.engine.cancel_leave(group_id)?))
    }

    /// See `Engine::dismiss_reinit_predecessor`. It re-evaluates the Welcomes
    /// deferred on the group, so Welcome holds are read again afterwards.
    pub fn dismiss_reinit_predecessor(&mut self, old_group_id: &GroupId) -> SessionResult<()> {
        self.with_welcome_publishes_paused(|session| {
            Ok(session.engine.dismiss_reinit_predecessor(old_group_id)?)
        })
    }

    /// See `Engine::scheduled_self_remove_auto_commit_delay_ms`.
    pub fn scheduled_self_remove_auto_commit_delay_ms(
        &mut self,
        group_id: &GroupId,
    ) -> SessionResult<Option<u64>> {
        Ok(self
            .engine
            .scheduled_self_remove_auto_commit_delay_ms(group_id)?)
    }

    /// See `Engine::retire_drained_queued_intent`.
    pub fn retire_drained_queued_intent(&mut self, intent: &QueuedIntentRef) -> SessionResult<()> {
        Ok(self
            .engine
            .retire_drained_queued_intent(&intent.group_id, &intent.intent_id)?)
    }

    pub fn retry_regenerated_queued_intent(&mut self, intent: &QueuedIntentRef) {
        self.engine
            .retry_regenerated_queued_intent(&intent.group_id, &intent.intent_id);
    }

    fn confirmation_effects(&mut self, event: GroupEvent) -> SessionEffects {
        let mut effects = self.collect_effects(vec![]);
        if !effects.events.contains(&event) {
            effects.events.insert(0, event);
        }
        effects
    }

    pub async fn confirm_published(
        &mut self,
        pending: PendingStateRef,
    ) -> SessionResult<SessionEffects> {
        tracing::debug!(
            target: TRACE_TARGET,
            method = "confirm_published",
            "confirming published state"
        );
        let event = self
            .run_engine_paused(|engine| engine.confirm_published(pending))
            .await?;
        let effects = self.confirmation_effects(event);
        tracing::debug!(
            target: TRACE_TARGET,
            method = "confirm_published",
            "published state confirmed"
        );
        Ok(effects)
    }

    pub async fn confirm_published_fanout(
        &mut self,
        pending: PendingStateRef,
        fanout: &mut OutboundFanout,
    ) -> SessionResult<SessionEffects> {
        let event = self
            .run_engine_paused(|engine| engine.confirm_published_fanout(pending, fanout))
            .await?;
        Ok(self.confirmation_effects(event))
    }

    pub(super) async fn confirm_published_fanout_and_retire(
        &mut self,
        pending: PendingStateRef,
        fanout: &mut OutboundFanout,
    ) -> SessionResult<SessionEffects> {
        let event = self
            .run_engine_paused(|engine| engine.confirm_published_fanout_and_retire(pending, fanout))
            .await?;
        Ok(self.confirmation_effects(event))
    }

    pub async fn publish_failed(
        &mut self,
        pending: PendingStateRef,
    ) -> SessionResult<SessionEffects> {
        tracing::debug!(
            target: TRACE_TARGET,
            method = "publish_failed",
            "recording publish failure"
        );
        self.run_engine_paused(|engine| engine.publish_failed(pending))
            .await?;
        tracing::debug!(
            target: TRACE_TARGET,
            method = "publish_failed",
            "publish failure recorded"
        );
        Ok(self.collect_effects(vec![]))
    }

    /// Roll back a commit every relay refused. On a later `pass`, a host's
    /// change the fanout names is recorded as not delivered (mdk#2332).
    pub async fn publish_failed_fanout(
        &mut self,
        pending: PendingStateRef,
        fanout: &mut OutboundFanout,
        pass: RollbackPass,
    ) -> SessionResult<SessionEffects> {
        self.run_engine_paused(|engine| engine.publish_failed_fanout(pending, fanout, pass))
            .await?;
        Ok(self.collect_effects(vec![]))
    }

    /// Roll back a commit that reached no relay and was given up, retiring
    /// the queued intent it was drained from as `not_delivered` (mdk#2332).
    pub async fn publish_not_delivered(
        &mut self,
        pending: PendingStateRef,
        fanout: &mut OutboundFanout,
        pass: RollbackPass,
    ) -> SessionResult<SessionEffects> {
        self.run_engine_paused(|engine| engine.publish_not_delivered(pending, fanout, pass))
            .await?;
        Ok(self.collect_effects(vec![]))
    }

    /// Roll back a commit none of whose relays will take it, retiring the
    /// queued intent it was drained from (mdk#2334).
    pub async fn publish_refused_as_too_large(
        &mut self,
        pending: PendingStateRef,
        fanout: Option<&mut OutboundFanout>,
        artifact: cgka_traits::OversizedArtifact,
        size_class: cgka_traits::EventSizeClass,
        pass: RollbackPass,
    ) -> SessionResult<SessionEffects> {
        self.run_engine_paused(|engine| {
            engine.publish_refused_as_too_large(pending, fanout, artifact, size_class, pass)
        })
        .await?;
        Ok(self.collect_effects(vec![]))
    }

    /// Roll back an unstaged commit drained from `queued_outbound_intents`
    /// and durably retire its queued intent as `ratchet_tree_blob_upload_failed`
    /// after Blossom upload retries are exhausted.
    pub async fn publish_failed_ratchet_tree_upload_refused(
        &mut self,
        pending: PendingStateRef,
    ) -> SessionResult<SessionEffects> {
        self.run_engine_paused(|engine| engine.publish_failed_ratchet_tree_upload_refused(pending))
            .await?;
        Ok(self.collect_effects(vec![]))
    }
    /// The queued intent the drain prepared `pending` from, for its frozen
    /// fanout to name (mdk#2332).
    pub fn drained_queued_intent_id(&self, pending: PendingStateRef) -> Option<MessageId> {
        self.engine.drained_queued_intent_id(pending)
    }

    /// The queued intent the drain prepared the application message or
    /// proposal `message_id` from, for its frozen fanout to name (mdk#2332).
    pub fn regenerated_queued_intent_id(&self, message_id: &MessageId) -> Option<MessageId> {
        self.engine
            .regenerated_queued_intent_for_message(message_id)
            .map(|(_, intent_id)| intent_id)
    }

    /// The stable kind of the host's change `pending` carries, for its frozen
    /// fanout to name (mdk#2332).
    pub fn host_change_kind(&self, pending: PendingStateRef) -> Option<&'static str> {
        self.engine.host_change_kind(pending)
    }

    /// Whether `pending` is the commit of a queued invite the drain prepared.
    pub fn pending_is_queued_invite(&self, pending: PendingStateRef) -> SessionResult<bool> {
        Ok(self.engine.pending_is_queued_invite(pending)?)
    }

    /// The queued intent record the drain prepared `pending` from, if still queued.
    pub fn queued_intent_for_pending(
        &self,
        pending: PendingStateRef,
    ) -> SessionResult<Option<cgka_traits::storage::QueuedOutboundIntent>> {
        Ok(self.engine.queued_intent_for_pending(pending)?)
    }

    /// Roll back an unstaged commit drained from `queued_outbound_intents` and
    /// immediately re-stage that same queued intent with `ratchet_tree_mode`.
    pub async fn restage_drained_queued_intent(
        &mut self,
        pending: PendingStateRef,
        ratchet_tree_mode: cgka_traits::ratchet_tree_reference::OutboundRatchetTreeMode,
    ) -> SessionResult<SendResult> {
        Ok(self
            .run_engine_paused(|engine| {
                engine.restage_drained_queued_intent(pending, ratchet_tree_mode)
            })
            .await?)
    }

    /// Bounded local policy recovery, driven by account maintenance.
    pub fn recover_pending_application_authority(&mut self) -> SessionResult<()> {
        self.engine.recover_pending_application_authority()?;
        Ok(())
    }

    pub fn drain(&mut self) -> SessionEffects {
        tracing::trace!(
            target: TRACE_TARGET,
            method = "drain",
            "draining session effects"
        );
        self.collect_effects(vec![])
    }

    pub fn epoch(&self, group_id: &GroupId) -> Result<EpochId, EngineError> {
        self.engine.epoch(group_id)
    }

    pub fn epoch_state(&self, group_id: &GroupId) -> Option<cgka_traits::EpochState> {
        self.engine.epoch_state(group_id)
    }

    /// Compact, current engine facts for a worker-owned conversation capture.
    pub fn group_authority(
        &self,
        group_id: &GroupId,
    ) -> SessionResult<cgka_engine::group_authority::GroupAuthoritySnapshot> {
        Ok(self.engine.group_authority(group_id)?)
    }

    /// Canonical leaf membership for device-scoped projection and token reconciliation.
    pub fn canonical_group_membership(
        &self,
        group_id: &GroupId,
    ) -> SessionResult<cgka_engine::group_authority::CanonicalGroupMembership> {
        Ok(self.engine.canonical_group_membership(group_id)?)
    }

    /// Canonical ratchet-tree and convergence-policy snapshot for `marmot-push-v2`.
    pub fn group_push_v2_context(&self, group_id: &GroupId) -> SessionResult<GroupPushV2Context> {
        Ok(self.engine.group_push_v2_context(group_id)?)
    }

    /// Sign a `PushSignedRecordV2` under the active own MLS leaf signing key.
    pub fn sign_push_record_v2(
        &self,
        group_id: &GroupId,
        platform: u8,
        server_pubkey: [u8; 32],
        token_fingerprint: [u8; 12],
        owner_ts: u64,
        payload: cgka_traits::PushSignedRecordV2Payload<'_>,
    ) -> SessionResult<SignedPushRecordV2> {
        Ok(self.engine.sign_push_record_v2(
            group_id,
            platform,
            server_pubkey,
            token_fingerprint,
            owner_ts,
            payload,
        )?)
    }

    /// Evaluate an inbound `PushSignedRecordV2` against the current canonical ratchet tree.
    pub fn verify_push_record_v2(
        &self,
        group_id: &GroupId,
        input: &PushRecordV2VerificationInput<'_>,
        signature: &[u8],
    ) -> SessionResult<Option<VerifiedPushRecordV2>> {
        Ok(self
            .engine
            .verify_push_record_v2(group_id, input, signature)?)
    }

    /// Compose host-owned persisted reads with compact live authority using
    /// this session's exact store and one deferred snapshot. The callback is
    /// synchronous/read-only; it must not access a different account store or
    /// use a startup/recovery copy of engine facts. No engine hydration runs.
    pub fn with_group_authority_snapshot<T, E>(
        &self,
        group_id: &GroupId,
        read: impl FnOnce(
            &SqliteAccountStorage,
            cgka_engine::group_authority::GroupAuthoritySnapshot,
        ) -> Result<T, E>,
    ) -> Result<T, E>
    where
        E: From<cgka_traits::StorageError> + From<SessionError>,
    {
        use cgka_traits::StorageProvider;
        self.storage.with_read_snapshot(|storage| {
            let authority = self.group_authority(group_id).map_err(E::from)?;
            read(storage, authority)
        })
    }

    /// A read view whose one method is [`Self::with_group_authority_snapshot`],
    /// for code a host hands the session to rather than calls it through.
    pub fn group_authority_view(&self) -> GroupAuthorityView<'_> {
        GroupAuthorityView { session: self }
    }

    pub fn disband_request(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<cgka_traits::DisbandRequest>, EngineError> {
        self.engine.disband_request(group_id)
    }

    pub fn reinit_successor(
        &self,
        predecessor_group_id: &GroupId,
    ) -> Result<Option<cgka_traits::GroupReInitLineageEdge>, SessionError> {
        use cgka_traits::storage::GroupStorage;
        Ok(self.storage.reinit_successor(predecessor_group_id)?)
    }

    pub fn disbanding_in_progress(&self, group_id: &GroupId) -> Result<bool, EngineError> {
        self.engine.disbanding_in_progress(group_id)
    }

    pub fn leave_in_progress(&self, group_id: &GroupId) -> Result<bool, EngineError> {
        self.engine.leave_in_progress(group_id)
    }

    pub fn disbanding_support_blockers(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<MemberId>, EngineError> {
        self.engine.disbanding_support_blockers(group_id)
    }

    /// Why this device cannot turn on `marmot.group.account-devices.v1` in
    /// `group_id` now, or `None` when it can. About the whole group: never
    /// which members or devices block it.
    pub fn account_devices_activation_refusal(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<AccountDevicesActivationRefusal>, EngineError> {
        self.engine.account_devices_activation_refusal(group_id)
    }

    /// See [`cgka_engine::engine::Engine::account_devices_activation_blockers`].
    pub fn account_devices_activation_blockers(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<(MemberId, AccountDevicesActivationRefusal)>, EngineError> {
        self.engine.account_devices_activation_blockers(group_id)
    }

    /// See [`cgka_engine::engine::Engine::sibling_add_refusal`].
    pub fn sibling_add_refusal(
        &self,
        group_id: &GroupId,
        sibling: &cgka_traits::engine::SiblingKeyPackage,
    ) -> Result<Option<cgka_traits::error::SiblingAddRefusal>, EngineError> {
        self.engine.sibling_add_refusal(group_id, sibling)
    }

    /// See [`cgka_engine::engine::Engine::chat_sibling_add_refusal`].
    pub fn chat_sibling_add_refusal(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<cgka_traits::error::SiblingAddRefusal>, EngineError> {
        self.engine.chat_sibling_add_refusal(group_id)
    }

    pub fn acknowledge_disband_failure(&self, group_id: &GroupId) -> Result<bool, EngineError> {
        self.engine.acknowledge_disband_failure(group_id)
    }

    pub fn put_outbound_fanout(&self, fanout: &OutboundFanout) -> SessionResult<()> {
        self.engine.put_outbound_fanout(fanout)?;
        Ok(())
    }

    /// Seal `welcomes` in order with the account signer, stopping at the
    /// first failure.
    pub async fn seal_welcomes(
        &self,
        welcomes: &[OutboundWelcome],
    ) -> Result<Vec<SealedWelcome>, PeelerError> {
        self.seal_welcomes_with_pow(welcomes, |_| 0).await
    }

    /// Seal `welcomes` in order with per-recipient NIP-13 PoW hints, stopping
    /// at the first failure.
    pub(crate) async fn seal_welcomes_with_pow(
        &self,
        welcomes: &[OutboundWelcome],
        pow_for_recipient: impl Fn(&MemberId) -> u8,
    ) -> Result<Vec<SealedWelcome>, PeelerError> {
        let mut sealed = Vec::with_capacity(welcomes.len());
        for welcome in welcomes {
            let pow = pow_for_recipient(&welcome.recipient);
            let (message, rewrap_material) = self.sealer.seal_welcome_for_pow(welcome, pow).await?;
            sealed.push(SealedWelcome {
                local_id: welcome.local_id.clone(),
                message,
                rewrap_material,
            });
        }
        Ok(sealed)
    }

    /// Read persisted opaque PoW re-wrap material for a retained outbound
    /// Welcome `id`, if stored.
    pub fn outbound_welcome_rewrap_material(
        &self,
        id: &MessageId,
    ) -> SessionResult<Option<Vec<u8>>> {
        Ok(self.engine.outbound_welcome_rewrap_material(id)?)
    }

    /// Replace unsealed Welcome rows with their sealed messages, writing
    /// `fanout` in the same transaction; see `Engine::bind_sealed_welcomes`.
    pub fn bind_sealed_welcomes(
        &mut self,
        sealed: &[SealedWelcome],
        fanout: Option<&OutboundFanout>,
    ) -> SessionResult<()> {
        self.engine.bind_sealed_welcomes(sealed, fanout)?;
        Ok(())
    }

    pub fn bind_sealed_ratchet_tree_welcomes(
        &mut self,
        sealed: &[SealedWelcome],
        releases: &[(MessageId, u64, u64)],
        fanout: Option<&OutboundFanout>,
    ) -> SessionResult<()> {
        self.engine
            .bind_sealed_ratchet_tree_welcomes(sealed, releases, fanout)?;
        Ok(())
    }

    /// Founding Welcomes still owed and not sealed yet.
    #[cfg(feature = "test-support")]
    pub fn unsealed_owed_welcomes(&self) -> SessionResult<Vec<OutboundWelcome>> {
        let (welcomes, _) = self.engine.unsealed_owed_welcomes()?;
        Ok(welcomes)
    }

    /// Founding/confirmed-commit Welcomes still owed with their persisted
    /// optional external ratchet-tree references.
    #[cfg(feature = "test-support")]
    pub fn unsealed_owed_welcomes_with_refs(
        &self,
    ) -> Result<(Vec<UnsealedOwedWelcome>, bool), EngineError> {
        self.engine.unsealed_owed_welcomes_with_refs()
    }

    /// Inject a one-shot storage lookup failure in `create_effects`.
    #[cfg(feature = "test-support")]
    pub fn fail_next_founding_welcome_ref_lookup_for_test(&mut self) {
        self.fail_next_founding_welcome_ref_lookup = true;
    }

    /// Whether maintenance still owes founding Welcome sealing.
    #[cfg(feature = "test-support")]
    pub fn founding_welcomes_unfinished_for_test(&self) -> bool {
        self.founding_welcomes_unfinished
    }

    pub(super) fn set_founding_welcome_clock(&mut self, clock: Arc<dyn WallClock>) {
        self.founding_welcome_clock = clock;
    }

    pub(super) fn founding_welcomes_unfinished(&self) -> bool {
        self.founding_welcomes_unfinished
    }

    /// Whether an external-tree Welcome that the last sealing pass held may be
    /// sealed now, because its Commit was selected again.
    pub(super) fn held_tree_welcome_is_ready(&self) -> SessionResult<bool> {
        if !self.tree_welcomes_await_commit {
            return Ok(false);
        }
        let (welcomes, _) = self.engine.unsealed_owed_welcomes_with_refs()?;
        for (welcome, pending) in welcomes {
            if pending.is_some() && !self.sent_welcome_awaits_commit(&welcome.local_id)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(super) async fn seal_owed_founding_welcomes(
        &mut self,
        pow_for_recipient: impl Fn(&MemberId) -> u8,
    ) -> SessionResult<Vec<TransportMessage>> {
        self.founding_welcomes_unfinished = true;
        self.tree_welcomes_await_commit = false;
        let (welcomes, unread) = self.engine.unsealed_owed_welcomes_with_refs()?;
        self.founding_welcomes_unfinished = unread;
        let pow_targets: HashMap<MemberId, u8> = welcomes
            .iter()
            .map(|(welcome, _)| {
                (
                    welcome.recipient.clone(),
                    pow_for_recipient(&welcome.recipient),
                )
            })
            .collect();
        Ok(self
            .seal_founding_welcomes(&welcomes, &pow_targets, FoundingSeal::Maintenance)
            .await)
    }

    pub fn pending_origin_message_id(&self, pending: PendingStateRef) -> SessionResult<MessageId> {
        Ok(self.engine.pending_origin_message_id(pending)?)
    }

    pub fn pending_fanout_kind(
        &self,
        pending: PendingStateRef,
    ) -> SessionResult<cgka_traits::FanoutPendingKind> {
        Ok(self.engine.pending_fanout_kind(pending)?)
    }

    pub fn outbound_fanouts(&self) -> SessionResult<Vec<OutboundFanout>> {
        Ok(self.engine.outbound_fanouts()?)
    }

    pub fn outbound_fanouts_for_group(
        &self,
        group_id: &GroupId,
    ) -> SessionResult<Vec<OutboundFanout>> {
        Ok(self.engine.outbound_fanouts_for_group(group_id)?)
    }

    /// A seeded-but-unhydrated group's frozen fanouts as stored, without
    /// hydrating it (`Engine::seeded_group_outbound_fanouts`).
    pub fn seeded_group_outbound_fanouts(
        &self,
        group_id: &GroupId,
    ) -> SessionResult<Vec<OutboundFanout>> {
        Ok(self.engine.seeded_group_outbound_fanouts(group_id)?)
    }

    /// Groups holding a stored frozen fanout, including unhydrated ones (mdk#2762).
    pub fn outbound_fanout_group_ids(&self) -> SessionResult<Vec<GroupId>> {
        Ok(self.engine.outbound_fanout_group_ids()?)
    }

    pub fn delete_outbound_fanout(&self, message_id: &MessageId) -> SessionResult<()> {
        self.engine.delete_outbound_fanout(message_id)?;
        Ok(())
    }

    /// Delete a terminal fanout, first merging `refusal`, its confirmed
    /// commit's refused relays, into the commit's refusal record, in one
    /// transaction (mdk#2333).
    pub fn retire_outbound_fanout(
        &self,
        fanout: &OutboundFanout,
        refusal: Option<&cgka_traits::maintenance::CommitRefusal>,
    ) -> SessionResult<()> {
        if let Some(group_id) = fanout.group_id() {
            self.engine.check_group_live(group_id)?;
        }
        Ok(self
            .storage
            .retire_outbound_fanout(fanout.message_id(), refusal)?)
    }

    /// Every stored commit refusal in the account (mdk#2333): an account-wide
    /// list, as [`Self::group_evolutions`] is.
    pub fn commit_refusals(&self) -> SessionResult<Vec<cgka_traits::maintenance::CommitRefusal>> {
        Ok(self.storage.commit_refusals()?)
    }

    /// The stored Welcome delivery records of the account, or of `group_id`
    /// (mdk#1706). Ungated, as [`Self::commit_refusals`] is, so a group that
    /// is not live still shows its invites as they last stood.
    pub fn welcome_delivery_records(
        &self,
        group_id: Option<&GroupId>,
    ) -> SessionResult<Vec<cgka_traits::maintenance::WelcomeDeliveryRecord>> {
        Ok(self.storage.welcome_delivery_records(group_id)?)
    }

    /// One Welcome's delivery record: one row's facts, ungated as
    /// [`Self::stored_message_state`] is.
    pub fn welcome_delivery_record(
        &self,
        welcome_id: &MessageId,
    ) -> SessionResult<Option<cgka_traits::maintenance::WelcomeDeliveryRecord>> {
        Ok(self.storage.welcome_delivery_record(welcome_id)?)
    }

    /// Write each of `records` that has no record yet, in one transaction
    /// (see the storage method); all of one live group's.
    pub fn insert_missing_welcome_delivery_records(
        &self,
        group_id: &GroupId,
        records: &[cgka_traits::maintenance::WelcomeDeliveryRecord],
    ) -> SessionResult<()> {
        self.engine.check_group_live(group_id)?;
        Ok(self
            .storage
            .insert_missing_welcome_delivery_records(records)?)
    }

    pub fn put_welcome_delivery_record(
        &self,
        record: &cgka_traits::maintenance::WelcomeDeliveryRecord,
    ) -> SessionResult<()> {
        self.engine.check_group_live(&record.group_id)?;
        Ok(self.storage.put_welcome_delivery_record(record)?)
    }

    /// Save a Welcome's retry record and, when given and stored, the change
    /// to its delivery record in one transaction (mdk#1706), so the counts
    /// never disagree with the retry record a pass left. The retry record is
    /// saved whatever the group's state; the delivery record only while the
    /// group (`delivery`'s first part) is live.
    pub fn put_transport_fanout_with_welcome_delivery(
        &self,
        fanout: &DurableTransportFanout,
        delivery: Option<(
            GroupId,
            &MessageId,
            impl FnOnce(&mut cgka_traits::maintenance::WelcomeDeliveryRecord),
        )>,
    ) -> SessionResult<Option<cgka_traits::maintenance::WelcomeDeliveryRecord>> {
        let delivery = delivery
            .filter(|(group_id, _, _)| self.engine.check_group_live(group_id).is_ok())
            .map(|(_, welcome_id, change)| (welcome_id, change));
        Ok(self
            .storage
            .put_transport_fanout_with_welcome_delivery(fanout, delivery)?)
    }

    /// Merge a confirmed commit's refused relays into its refusal record,
    /// creating it when there is none; never clears `acknowledged`.
    pub fn merge_commit_refusal(
        &self,
        refusal: &cgka_traits::maintenance::CommitRefusal,
    ) -> SessionResult<()> {
        self.engine.check_group_live(&refusal.group_id)?;
        Ok(self.storage.merge_commit_refusal(refusal)?)
    }

    /// Acknowledge every refusal record of the group (mdk#2333).
    pub fn acknowledge_commit_refusals(&self, group_id: &GroupId) -> SessionResult<()> {
        self.engine.check_group_live(group_id)?;
        Ok(self.storage.acknowledge_commit_refusals(group_id)?)
    }

    /// Delete a commit's refusal record, as when convergence withdraws it.
    pub fn delete_commit_refusal(
        &self,
        refusal: &cgka_traits::maintenance::CommitRefusal,
    ) -> SessionResult<()> {
        self.engine.check_group_live(&refusal.group_id)?;
        Ok(self.storage.delete_commit_refusal(&refusal.fanout_id)?)
    }

    /// The group's changes that were not delivered (mdk#2332), oldest first:
    /// each a queued intent the drain retired, or a host's change whose
    /// commit rolled back after the call that staged it returned. Only a
    /// live group answers (mdk#2602).
    pub fn changes_not_delivered(
        &self,
        group_id: &GroupId,
    ) -> SessionResult<Vec<cgka_traits::storage::ChangeNotDelivered>> {
        self.engine.check_group_live(group_id)?;
        Ok(
            cgka_traits::storage::OutboundIntentStorage::changes_not_delivered(
                &self.storage,
                group_id,
            )?,
        )
    }

    /// Delete the group's not-delivered record for `commit_id` (mdk#2332),
    /// saying whether there was one. Only a live group's record is deleted
    /// (mdk#2602).
    pub fn acknowledge_change_not_delivered(
        &self,
        group_id: &GroupId,
        commit_id: &MessageId,
    ) -> SessionResult<bool> {
        self.engine.check_group_live(group_id)?;
        Ok(
            cgka_traits::storage::OutboundIntentStorage::delete_change_not_delivered(
                &self.storage,
                group_id,
                commit_id,
            )?,
        )
    }

    /// The engine's liveness check for a group (`Engine::check_group_live`).
    pub fn check_group_live(&self, group_id: &GroupId) -> SessionResult<()> {
        Ok(self.engine.check_group_live(group_id)?)
    }

    /// The stable kind name of the group's queued intent `intent_id`, such as
    /// `update_group_data` (mdk#2332), or `None` once it is no longer queued.
    /// Only a live group answers (mdk#2602).
    pub fn queued_intent_kind(
        &self,
        group_id: &GroupId,
        intent_id: &MessageId,
    ) -> SessionResult<Option<&'static str>> {
        self.engine.check_group_live(group_id)?;
        Ok(
            cgka_traits::storage::OutboundIntentStorage::list_queued_outbound_intents(
                &self.storage,
                group_id,
            )?
            .into_iter()
            .find(|record| &record.id == intent_id)
            .map(|record| send_intent_kind(&record.intent)),
        )
    }

    /// The accounts the group's queued invites add: the recipients of the
    /// Welcomes their drain judges for size (mdk#3499).
    pub fn queued_invitees(&self, group_id: &GroupId) -> SessionResult<Vec<MemberId>> {
        let queued = cgka_traits::storage::OutboundIntentStorage::list_queued_outbound_intents(
            &self.storage,
            group_id,
        )?;
        Ok(queued
            .iter()
            .flat_map(|record| match &record.intent {
                SendIntent::Invite { key_packages, .. } => key_package_recipients(key_packages),
                _ => Vec::new(),
            })
            .collect())
    }

    pub fn pending_group_id(&self, pending: PendingStateRef) -> SessionResult<GroupId> {
        Ok(self.engine.pending_group_id(pending)?)
    }

    pub fn members(&self, group_id: &GroupId) -> Result<Vec<Member>, EngineError> {
        self.engine.members(group_id)
    }

    pub fn own_leaf_index(&self, group_id: &GroupId) -> Result<u32, EngineError> {
        self.engine.own_leaf_index(group_id)
    }

    pub fn self_id(&self) -> MemberId {
        self.engine.self_id()
    }

    /// This device's MLS signature key (`CgkaEngine::own_signature_key`).
    pub fn own_signature_key(&self) -> Vec<u8> {
        self.engine.own_signature_key()
    }

    /// Every MLS signature public key this device holds or has held across any
    /// signature scheme.
    pub fn own_signature_keys(&self) -> SessionResult<Vec<Vec<u8>>> {
        Ok(self.engine.own_signature_keys()?)
    }

    /// Live MLS ciphersuite id for `group_id`.
    pub fn group_ciphersuite_id(&self, group_id: &GroupId) -> SessionResult<u16> {
        Ok(u16::from(self.engine.group_ciphersuite(group_id)?))
    }

    /// Public MLS leaf signature key bytes for `ciphersuite`.
    pub fn own_signature_key_for_ciphersuite(&self, ciphersuite: u16) -> SessionResult<Vec<u8>> {
        let suite = cgka_engine::engine::validate_configured_ciphersuite(ciphersuite)?;
        Ok(self.engine.own_signature_key_for_ciphersuite(suite)?)
    }

    /// Whether the local engine currently holds valid `(0x8009, 0x8011)` account
    /// proof material for `ciphersuite`.
    pub fn own_account_proof_set(&self, ciphersuite: u16) -> SessionResult<(bool, bool)> {
        let suite = cgka_engine::engine::validate_configured_ciphersuite(ciphersuite)?;
        Ok(self.engine.own_account_proof_set(suite))
    }

    /// Whether freshly minted KeyPackages and replacement leaves advertise
    /// `marmot-push-v2` (`0xf2e3`).
    pub fn advertises_push_v2(&self) -> bool {
        self.engine.advertises_push_v2()
    }

    /// The account `ML-DSA-44` public key this device's `0x8011` proof for
    /// `ciphersuite` carries, when it holds one.
    pub fn own_account_pq_pubkey(
        &self,
        ciphersuite: u16,
    ) -> SessionResult<Option<[u8; cgka_traits::app_components::ML_DSA_44_PUBLIC_KEY_LEN]>> {
        let suite = cgka_engine::engine::validate_configured_ciphersuite(ciphersuite)?;
        Ok(self.engine.own_account_pq_pubkey(suite))
    }

    /// Adopt the account `ML-DSA-44` key `signer` holds (mdk#4174): every
    /// `0x8011` proof is signed again under it, and maintenance then replaces
    /// the KeyPackages and refreshes the leaves that carry the previous key.
    pub fn replace_account_identity_proof_v3_signer(
        &mut self,
        signer: &dyn AccountIdentityProofV3Signer,
    ) -> SessionResult<()> {
        Ok(self
            .engine
            .replace_account_identity_proof_v3_signer(signer)?)
    }

    /// Summarize non-blank leaves in `group_id`'s canonical ratchet tree for
    /// PQ key consistency, proof carriage, and `0xf2e3` push-v2 readiness.
    pub fn group_member_pq_keys(
        &self,
        group_id: &GroupId,
        roster: Option<&cgka_traits::app_components::DeviceRosterV1>,
    ) -> SessionResult<Vec<GroupLeafPqKeyInfo>> {
        Ok(self.engine.group_member_pq_keys(group_id, roster)?)
    }

    /// See `CgkaEngine::expect_device_group_welcome`.
    pub fn expect_device_group_welcome(
        &mut self,
        expectation: &DeviceGroupWelcomeExpectation,
    ) -> Result<(), EngineError> {
        self.engine.expect_device_group_welcome(expectation)
    }

    /// See [`cgka_engine::engine::Engine::history_public_key`].
    pub fn history_public_key(&self) -> SessionResult<Vec<u8>> {
        Ok(self.engine.history_public_key()?)
    }

    /// See [`cgka_engine::engine::Engine::history_public_key_for_ciphersuite`].
    pub fn history_public_key_for_ciphersuite(&self, ciphersuite: u16) -> SessionResult<Vec<u8>> {
        let suite = cgka_engine::engine::validate_configured_ciphersuite(ciphersuite)?;
        Ok(self.engine.history_public_key_for_ciphersuite(suite)?)
    }

    /// See [`cgka_engine::engine::Engine::seal_history`].
    pub fn seal_history(
        &self,
        recipient_public_key: &[u8],
        context: &[u8],
        plaintext: &[u8],
    ) -> Option<Vec<u8>> {
        self.engine
            .seal_history(recipient_public_key, context, plaintext)
    }

    /// See [`cgka_engine::engine::Engine::seal_history_for_ciphersuite`].
    pub fn seal_history_for_ciphersuite(
        &self,
        recipient_public_key: &[u8],
        context: &[u8],
        plaintext: &[u8],
        ciphersuite: u16,
    ) -> SessionResult<Option<Vec<u8>>> {
        let suite = cgka_engine::engine::validate_configured_ciphersuite(ciphersuite)?;
        Ok(self.engine.seal_history_for_ciphersuite(
            recipient_public_key,
            context,
            plaintext,
            suite,
        )?)
    }

    /// See [`cgka_engine::engine::Engine::open_history`].
    pub fn open_history(
        &self,
        context: &[u8],
        sealed: &[u8],
    ) -> SessionResult<Option<SecretBytes>> {
        Ok(self.engine.open_history(context, sealed)?)
    }

    /// See [`cgka_engine::engine::Engine::open_history_for_ciphersuite`].
    pub fn open_history_for_ciphersuite(
        &self,
        context: &[u8],
        sealed: &[u8],
        ciphersuite: u16,
    ) -> SessionResult<Option<SecretBytes>> {
        let suite = cgka_engine::engine::validate_configured_ciphersuite(ciphersuite)?;
        Ok(self
            .engine
            .open_history_for_ciphersuite(context, sealed, suite)?)
    }

    /// See [`cgka_engine::engine::Engine::recovery_public_key_v1`].
    pub fn recovery_public_key_v1(
        &self,
        entropy: &[u8; RECOVERY_V1_ENTROPY_LEN],
    ) -> SessionResult<Vec<u8>> {
        Ok(self.engine.recovery_public_key_v1(entropy)?)
    }

    /// See [`cgka_engine::engine::Engine::recovery_public_key_v2`].
    pub fn recovery_public_key_v2(
        &self,
        entropy: &[u8; RECOVERY_V2_ENTROPY_LEN],
    ) -> SessionResult<Vec<u8>> {
        Ok(self.engine.recovery_public_key_v2(entropy)?)
    }

    /// See [`cgka_engine::engine::Engine::seal_to_recovery_key`].
    pub fn seal_to_recovery_key(
        &self,
        recovery_public_key: &[u8],
        context: &[u8],
        plaintext: &[u8],
    ) -> Option<Vec<u8>> {
        self.engine
            .seal_to_recovery_key(recovery_public_key, context, plaintext)
    }

    /// See [`cgka_engine::engine::Engine::open_with_recovery_key_v1`].
    pub fn open_with_recovery_key_v1(
        &self,
        entropy: &[u8; RECOVERY_V1_ENTROPY_LEN],
        context: &[u8],
        sealed: &[u8],
    ) -> SessionResult<Option<SecretBytes>> {
        Ok(self
            .engine
            .open_with_recovery_key_v1(entropy, context, sealed)?)
    }

    /// See [`cgka_engine::engine::Engine::open_with_recovery_key_v2`].
    pub fn open_with_recovery_key_v2(
        &self,
        entropy: &[u8; RECOVERY_V2_ENTROPY_LEN],
        context: &[u8],
        sealed: &[u8],
    ) -> SessionResult<Option<SecretBytes>> {
        Ok(self
            .engine
            .open_with_recovery_key_v2(entropy, context, sealed)?)
    }

    /// See `CgkaEngine::withdraw_device_group_welcome`.
    pub fn withdraw_device_group_welcome(
        &mut self,
        group_id: &GroupId,
    ) -> Result<bool, EngineError> {
        self.engine.withdraw_device_group_welcome(group_id)
    }

    pub fn key_package_supports_ratchet_tree_reference(
        &self,
        kp: &KeyPackage,
    ) -> SessionResult<bool> {
        Ok(self
            .engine
            .key_package_supports_ratchet_tree_reference(kp)?)
    }

    /// See `Engine::private_key_package_supports_ratchet_tree_reference`.
    pub fn private_key_package_supports_ratchet_tree_reference(
        &self,
        kp: &KeyPackage,
    ) -> SessionResult<bool> {
        Ok(self
            .engine
            .private_key_package_supports_ratchet_tree_reference(kp)?)
    }

    pub fn measure_inline_invite_welcomes(
        &self,
        group_id: &GroupId,
        key_packages: Vec<KeyPackage>,
        initial_admins: Vec<MemberId>,
    ) -> SessionResult<(Vec<OutboundWelcome>, bool)> {
        Ok(self
            .engine
            .measure_inline_invite_welcomes(group_id, key_packages, initial_admins)?)
    }

    pub fn measure_inline_sibling_add_welcome(
        &self,
        group_id: &GroupId,
        siblings: &[cgka_traits::engine::SiblingKeyPackage],
        forwarded: cgka_traits::engine::ForwardedInvitation,
    ) -> SessionResult<(usize, bool)> {
        Ok(self
            .engine
            .measure_inline_sibling_add_welcome(group_id, siblings, forwarded)?)
    }

    pub fn staged_sibling_welcome_max_bytes(
        &self,
        group_id: &GroupId,
        commit_id: &MessageId,
    ) -> SessionResult<Option<usize>> {
        Ok(self
            .engine
            .staged_sibling_welcome_max_bytes(group_id, commit_id)?)
    }

    pub(crate) fn sealed_welcome_len_with_pow(
        &self,
        welcome: &OutboundWelcome,
        pow_difficulty: u8,
    ) -> usize {
        self.sealer
            .sealed_welcome_len_with_pow(welcome, pow_difficulty)
    }

    /// Lend the engine's custody of outbound ratchet trees.
    pub fn ratchet_tree_custody(&self) -> SessionRatchetTreeCustody<'_> {
        self.engine.ratchet_tree_custody()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn set_ratchet_tree_custody_policy(&mut self, policy: RatchetTreeCustodyPolicy) {
        self.engine.set_ratchet_tree_custody_policy(policy);
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn set_convergence_policy(
        &mut self,
        policy: CanonicalizationPolicy,
    ) -> Result<(), EngineError> {
        tracing::debug!(
            target: TRACE_TARGET,
            method = "set_convergence_policy",
            "updating convergence policy"
        );
        self.engine
            .set_convergence_policy(policy)
            .map_err(|e| EngineError::Other(format!("convergence policy: {e}")))
    }

    /// The account-device's audit recorder. Engine rows and every row
    /// recorded through a clone of this handle share one writer, recording
    /// session and sequence.
    pub fn audit_recorder(&self) -> &SharedRecorder {
        &self.audit
    }

    /// A create's effects. Founding Welcomes are sealed and bound here, before
    /// the effects leave the session, because the app reads their transport
    /// ids. A failure to seal or bind does not fail the create: the group is
    /// already canonical, the effects list only the Welcomes bound, and
    /// maintenance seals the rest.
    async fn create_effects(
        &mut self,
        group_id: &GroupId,
        result: SendResult,
        welcome_pow: &HashMap<MemberId, u8>,
    ) -> SessionResult<SessionEffects> {
        let SendResult::FoundingGroupCreated { welcomes } = result else {
            return Ok(self.collect_effects(vec![result]));
        };
        if welcomes.is_empty() {
            let mut effects = self.collect_effects(Vec::new());
            effects.publish.insert(
                0,
                PublishWork::FoundingGroupCreated {
                    welcomes: Vec::new(),
                },
            );
            return Ok(effects);
        }
        #[cfg(feature = "test-support")]
        let injected_lookup_error = std::mem::take(&mut self.fail_next_founding_welcome_ref_lookup);
        #[cfg(not(feature = "test-support"))]
        let injected_lookup_error = false;
        let lookup = if injected_lookup_error {
            Err(EngineError::Storage(cgka_traits::StorageError::Backend(
                "injected founding welcome ref lookup failure".into(),
            )))
        } else {
            self.engine
                .unsealed_owed_welcomes_with_refs_for_group(group_id)
        };
        let mut owed_with_refs: Vec<UnsealedOwedWelcome> = Vec::new();
        let mut missing_or_failed = false;
        match lookup {
            Ok(rows) => {
                let mut refs_by_id: HashMap<MessageId, Option<_>> = rows
                    .into_iter()
                    .map(|(w, pending_ref)| (w.local_id, pending_ref))
                    .collect();
                for welcome in &welcomes {
                    if let Some(pending_ref) = refs_by_id.remove(&welcome.local_id) {
                        owed_with_refs.push((welcome.clone(), pending_ref));
                    } else {
                        missing_or_failed = true;
                    }
                }
                if missing_or_failed {
                    tracing::warn!(
                        target: TRACE_TARGET,
                        method = "create_effects",
                        welcome_count = welcomes.len(),
                        matched_count = owed_with_refs.len(),
                        "deferred missing founding Welcome reference rows for maintenance"
                    );
                }
            }
            Err(error) => {
                missing_or_failed = true;
                tracing::warn!(
                    target: TRACE_TARGET,
                    method = "create_effects",
                    transient = error.is_transient(),
                    "deferred founding Welcome sealing: failed to load persisted Welcome references"
                );
            }
        }
        let welcomes = if owed_with_refs.is_empty() {
            Vec::new()
        } else {
            self.seal_founding_welcomes(&owed_with_refs, welcome_pow, FoundingSeal::Create)
                .await
        };
        if missing_or_failed {
            self.founding_welcomes_unfinished = true;
        }
        let mut effects = self.collect_effects(Vec::new());
        effects
            .publish
            .insert(0, PublishWork::FoundingGroupCreated { welcomes });
        Ok(effects)
    }

    /// Seal and bind each of the unsealed `Founding` or `ConfirmedCommit`
    /// `welcomes` it can, and return the sealed messages bound. One Welcome
    /// that fails to seal (or whose staged external blob is missing
    /// locators) holds back no other. Sealing is what releases a Welcome with
    /// an external tree: it names the deadline, so each gets its own full
    /// retention here, and none is sealed while its Commit is not selected.
    async fn seal_founding_welcomes(
        &mut self,
        welcomes: &[UnsealedOwedWelcome],
        welcome_pow: &HashMap<MemberId, u8>,
        source: FoundingSeal,
    ) -> Vec<TransportMessage> {
        if welcomes.is_empty() {
            return Vec::new();
        }
        // An immediate create can be dropped while waiting for its signer.
        let mut unfinished = std::mem::replace(&mut self.founding_welcomes_unfinished, true);
        let mut sealed: Vec<SealedWelcome> = Vec::with_capacity(welcomes.len());
        let mut releases: Vec<(MessageId, u64, u64)> = Vec::new();
        let retention_secs = self.engine.ratchet_tree_custody().policy().retention_secs;
        for (welcome, pending_ref) in welcomes {
            if !self.founding_welcome_may_seal(&welcome.local_id, &mut unfinished) {
                continue;
            }
            let mut welcome_to_seal = welcome.clone();
            if let Some(pending) = pending_ref {
                // Sealing the ones before it may have taken a while.
                let now_secs = self.founding_welcome_clock.now().0;
                let available_until = now_secs.saturating_add(retention_secs);
                match self.sent_welcome_awaits_commit(&welcome.local_id) {
                    Ok(false) => {}
                    Ok(true) => {
                        self.tree_welcomes_await_commit = true;
                        continue;
                    }
                    Err(_) => {
                        unfinished = true;
                        continue;
                    }
                }
                let Ok(Some(blob)) = self
                    .engine
                    .ratchet_tree_custody()
                    .outbound_blob(&pending.blob_sha256)
                else {
                    unfinished = true;
                    continue;
                };
                if blob.state == OutboundRatchetTreeBlobState::Condemned || blob.locators.is_empty()
                {
                    let _ = self.expire_sent_welcome(&welcome.local_id, Timestamp(now_secs));
                    continue;
                }
                let Ok(reference) = blob.to_reference(available_until) else {
                    unfinished = true;
                    continue;
                };
                welcome_to_seal
                    .metadata
                    .get_or_insert_with(|| cgka_traits::WelcomeMetadata {
                        key_package_event_id: MessageId::new(Vec::new()),
                        key_package_ref: None,
                        relays: Vec::new(),
                        ratchet_tree_reference: None,
                        pq_wrap: None,
                    })
                    .ratchet_tree_reference = Some(reference);
                releases.push((welcome.local_id.clone(), now_secs, available_until));
            }
            let pow = welcome_pow.get(&welcome.recipient).copied().unwrap_or(0);
            let seal = self.sealer.seal_welcome_for_pow(&welcome_to_seal, pow);
            let sealed_wrap = match source {
                FoundingSeal::Create => seal.await.ok(),
                FoundingSeal::Maintenance => tokio::time::timeout(MAINTENANCE_SEAL_TIMEOUT, seal)
                    .await
                    .ok()
                    .and_then(Result::ok),
            };
            if let Some((message, rewrap_material)) = sealed_wrap {
                sealed.push(SealedWelcome {
                    local_id: welcome.local_id.clone(),
                    message,
                    rewrap_material,
                });
            } else {
                unfinished = true;
            }
        }
        sealed.retain(|welcome| self.founding_welcome_may_seal(&welcome.local_id, &mut unfinished));
        if !sealed.is_empty()
            && let Err(error) = self.bind_sealed_ratchet_tree_welcomes(&sealed, &releases, None)
        {
            unfinished = true;
            tracing::debug!(
                target: TRACE_TARGET,
                method = "seal_founding_welcomes",
                transient = error.is_transient(),
                unbound = sealed.len(),
                "sealed founding Welcomes left unbound for maintenance"
            );
            sealed.clear();
        }
        self.founding_welcomes_unfinished = unfinished;
        sealed.into_iter().map(|sealed| sealed.message).collect()
    }

    fn founding_welcome_may_seal(&self, id: &MessageId, unfinished: &mut bool) -> bool {
        let now = self.founding_welcome_clock.now();
        match self.outbound_welcome_status(id, now) {
            Ok(OutboundWelcomeStatus::Waiting) => return true,
            Ok(OutboundWelcomeStatus::PastDeadline) => {
                if matches!(self.expire_sent_welcome(id, now), Ok(Some(_))) {
                    return false;
                }
            }
            Ok(_) => return false,
            Err(_) => {}
        }
        *unfinished = true;
        false
    }

    fn regenerated_intent(&self, message: &MessageId) -> Option<QueuedIntentRef> {
        self.engine
            .regenerated_queued_intent_for_message(message)
            .map(|(group_id, intent_id)| QueuedIntentRef {
                group_id,
                intent_id,
            })
    }

    fn collect_effects(&mut self, results: Vec<SendResult>) -> SessionEffects {
        let mut effects = SessionEffects {
            events: self.engine.drain_events(),
            publish: Vec::new(),
            queued: Vec::new(),
            pending_convergence: self.engine.drain_pending_convergence_groups(),
        };
        for result in results {
            match result {
                SendResult::NoChange { .. }
                | SendResult::DisbandRequested { .. }
                | SendResult::LeaveRequested { .. } => {}
                SendResult::ApplicationMessage {
                    msg,
                    group_id,
                    app_event_id,
                    source_epoch,
                    retention,
                    authority,
                    gives_way,
                } => {
                    let queued_intent = self.regenerated_intent(&msg.id);
                    effects.publish.push(PublishWork::ApplicationMessage {
                        msg,
                        queued_intent,
                        group_id,
                        app_event_id,
                        source_epoch,
                        retention,
                        authority,
                        gives_way,
                    });
                }
                SendResult::Proposal { msg } => {
                    effects.publish.push(PublishWork::Proposal { msg });
                }
                SendResult::GroupEvolution {
                    msg,
                    welcomes,
                    pending,
                } => effects.publish.push(PublishWork::GroupEvolution {
                    msg,
                    welcomes,
                    pending,
                }),
                SendResult::GroupCreated { welcomes, pending } => effects
                    .publish
                    .push(PublishWork::GroupCreated { welcomes, pending }),
                SendResult::FoundingGroupCreated { .. } => {
                    unreachable!("founding Welcomes are sealed in create_effects")
                }
                SendResult::Queued {
                    group_id,
                    intent_id,
                } => effects.queued.push(QueuedIntentRef {
                    group_id,
                    intent_id,
                }),
            }
        }
        for auto in self.engine.drain_auto_publish() {
            effects.publish.push(PublishWork::AutoPublish {
                msg: auto.msg,
                pending: auto.pending,
                welcomes: auto.welcomes,
            });
        }
        for msg in self.engine.drain_auto_proposals() {
            effects.publish.push(PublishWork::Proposal { msg });
        }
        effects
            .pending_convergence
            .extend(self.engine.drain_pending_convergence_groups());
        effects.events.extend(self.engine.drain_events());
        tracing::trace!(
            target: TRACE_TARGET,
            method = "collect_effects",
            event_count = effects.events.len(),
            publish_count = effects.publish.len(),
            queued_count = effects.queued.len(),
            "session effects collected"
        );
        effects
    }
}

/// The accounts `key_packages` belong to: the recipients of the Welcomes an
/// invite of them sends. A KeyPackage the engine would refuse names no one.
pub(crate) fn key_package_recipients(key_packages: &[KeyPackage]) -> Vec<MemberId> {
    key_packages
        .iter()
        .filter_map(|key_package| cgka_engine::key_package_member_id(key_package).ok())
        .collect()
}

fn send_intent_kind(intent: &SendIntent) -> &'static str {
    match intent {
        SendIntent::AppMessage { .. } => "app_message",
        SendIntent::Invite { .. } => "invite",
        SendIntent::RecoverMembers { .. } => "recover_members",
        SendIntent::RemoveMembers { .. } => "remove_members",
        SendIntent::FinishUndoneLeaves { .. } => "finish_undone_leaves",
        SendIntent::AddOwnAccountDevices { .. } => "add_own_account_devices",
        SendIntent::RemoveOwnAccountDevices { .. } => "remove_own_account_devices",
        SendIntent::Leave { .. } => "leave",
        SendIntent::StepDownAndLeave { .. } => "step_down_and_leave",
        SendIntent::SelfUpdate { .. } => "self_update",
        SendIntent::UpdateAppComponents { .. } => "update_app_components",
        SendIntent::ReplaceDeviceEntry { .. } => "replace_device_entry",
        SendIntent::ReplaceAccountEntry { .. } => "replace_account_entry",
        SendIntent::UpdateGroupData { .. } => "update_group_data",
        SendIntent::EnableDisbanding { .. } => "enable_disbanding",
        SendIntent::EnableAccountDevices { .. } => "enable_account_devices",
        SendIntent::LinkDevice { .. } => "link_device",
        SendIntent::UnlinkDevice { .. } => "unlink_device",
        SendIntent::ImportDeviceGroupRejections { .. } => "import_device_group_rejections",
        SendIntent::RecordRemovedSlot { .. } => "record_removed_slot",
        SendIntent::Disband { .. } => "disband",
    }
}

fn send_result_kind(result: &SendResult) -> &'static str {
    match result {
        SendResult::NoChange { .. } => "no_change",
        SendResult::DisbandRequested { .. } => "disband_requested",
        SendResult::LeaveRequested { .. } => "leave_requested",
        SendResult::ApplicationMessage { .. } => "application_message",
        SendResult::Queued { .. } => "queued",
        SendResult::Proposal { .. } => "proposal",
        SendResult::GroupEvolution { .. } => "group_evolution",
        SendResult::GroupCreated { .. } | SendResult::FoundingGroupCreated { .. } => {
            "group_created"
        }
    }
}

fn ingest_outcome_kind(outcome: &IngestOutcome) -> &'static str {
    match outcome {
        IngestOutcome::Processed => "processed",
        IngestOutcome::GroupRecovery { .. } => "account_control",
        IngestOutcome::InboxSealed => "inbox_sealed",
        IngestOutcome::Buffered { .. } => "buffered",
        IngestOutcome::Ignored { .. } => "ignored",
        IngestOutcome::LocalState { .. } => "local_state",
        IngestOutcome::TransportDeferred { .. } => "transport_deferred",
        IngestOutcome::ResourceRefused { .. } => "resource_refused",
        IngestOutcome::Stale { .. } => "stale",
        IngestOutcome::Rejected { .. } => "rejected",
    }
}

fn audit_transport_context(source: TransportDeliverySource) -> AuditTransportContext {
    let TransportDeliverySource {
        transport,
        plane,
        endpoint,
        subscription_id,
        wire,
    } = source;
    let transport_source = transport.0;
    let delivery_plane = delivery_plane_label(plane).to_string();
    let relay_url = endpoint.map(|endpoint| endpoint.0);
    // The transport-layer wire identifiers are the same values Nostr surfaces as
    // its event id/kind/pubkey, so mirror them into the `nostr_*` envelope
    // fields for the only transport that exists today. Generic transports leave
    // those unset.
    let is_nostr = transport_source == "nostr";
    let audit_wire = wire.map(|wire| {
        let (nostr_event_id, nostr_kind, nostr_pubkey_hex) = if is_nostr {
            (
                wire.wire_id.clone(),
                wire.wire_kind,
                wire.wire_pubkey_hex.clone(),
            )
        } else {
            (None, None, None)
        };
        AuditTransportWire {
            transport: Some(transport_source.clone()),
            delivery_plane: Some(delivery_plane.clone()),
            wire_id: wire.wire_id,
            // The audit envelope carries the wire kind as a string; the numeric
            // Nostr kind stays on `nostr_kind`.
            wire_kind: wire.wire_kind.map(|kind| kind.to_string()),
            wire_pubkey_hex: wire.wire_pubkey_hex,
            transport_group_id: wire.transport_group_id,
            relay_url: relay_url.clone(),
            subscription_id: subscription_id.clone(),
            nostr_event_id,
            nostr_kind,
            nostr_pubkey_hex,
            gift_wrap_event_id: wire.gift_wrap_event_id,
            // Welcome rumor / key-package-tag ids are only known after peeling a
            // gift wrap; the inbound carrier does not surface them here.
            welcome_nostr_event_id: None,
            welcome_rumor_event_id: None,
            welcome_key_package_tag: None,
            publish_result_id: None,
        }
    });
    AuditTransportContext {
        transport_source,
        delivery_plane: Some(delivery_plane),
        relay_url,
        subscription_id,
        wire: audit_wire,
    }
}

fn delivery_plane_label(plane: TransportDeliveryPlane) -> &'static str {
    match plane {
        TransportDeliveryPlane::Discovery => "discovery",
        TransportDeliveryPlane::AccountInbox => "account_inbox",
        TransportDeliveryPlane::Group => "group",
        TransportDeliveryPlane::Ephemeral => "ephemeral",
    }
}

/// Move synchronous MLS/SQLite work off a multi-threaded Tokio worker when
/// explicitly opted in by a spawned multi-thread worker task (`enabled == true`).
/// Callers that may run inside a `tokio::task::LocalSet` leave `enabled == false`
/// so `block_in_place` never panics.
fn run_blocking_in_place<T>(enabled: bool, work: impl FnOnce() -> T) -> T {
    if !enabled {
        return work();
    }
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(work)
        }
        _ => work(),
    }
}

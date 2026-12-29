//! Account-device runtime: drives session effects through transport publish,
//! confirmation, and rollback, and the effect aggregates it produces.

mod group_recovery;
pub use group_recovery::GroupRejoinStatus;

/// Closed timing boundaries; callbacks receive no delivery or identity data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountIngestPhase {
    Engine,
    EffectPublication,
}

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use cgka_engine::RollbackPass;
use cgka_traits::app_components::{
    DeviceRosterV1, DeviceSlotId, DeviceTagClaim, derive_suite_slot,
};
use cgka_traits::engine::{
    CreateGroupOptions, CreateGroupRequest, GroupEvent, GroupHydrationQuarantineReason, KeyPackage,
    OutboundWelcome, SealedWelcome, SendIntent, SupersededIntentReport,
};
use cgka_traits::engine_state::PendingStateRef;
use cgka_traits::group::{Group, Member};
use cgka_traits::ingest::IngestOutcome;
use cgka_traits::maintenance::KEY_PACKAGE_GENERATION_REVISION;
use cgka_traits::maintenance::{
    CommitRefusal, DurableGroupEvolution, DurableTransportFanout, GroupEvolutionPhase,
    GroupEvolutionSemantic, GroupMaintenanceStatus, KeyPackageLifecycleState,
    MaintenanceObligation, MaintenancePhase, MaintenanceTrigger, PendingKeyPackageReplacement,
    PeriodicMaintenancePolicy, PostJoinHistoryFetch, PostJoinHistoryFetchCompletion,
    PostJoinHistoryFetchOutcome, RetainedKeyPackagePrivateMaterial, SendMaintenanceDisposition,
    TransportFanoutAttemptState, TransportFanoutTarget,
};
use cgka_traits::peeler::InboxSealer;
use cgka_traits::ratchet_tree_reference::{
    OutboundRatchetTreeMode, RATCHET_TREE_REFERENCE_VERSION, RatchetTreeLocator,
    RatchetTreeReference,
};
use cgka_traits::storage::{DeviceGroupWelcomeExpectation, RosterTagKey};
use cgka_traits::transport::{TransportEnvelope, TransportMessage};
use cgka_traits::{AppComponentId, DEFAULT_CIPHERSUITE_ID};
use cgka_traits::{
    EngineError, EpochId, FanoutAcknowledgement, FanoutMlsState, FanoutPendingKind, GroupId,
    MemberId, MessageState, OutboundApplicationMessage, OutboundFanout, OutboundFanoutOutcome,
    RefusedTarget, StorageError, Timestamp, TransportAccountActivation, TransportAdapter,
    TransportAdapterError, TransportDelivery, TransportDeliveryPlane, TransportEndpoint,
    TransportEndpointAckKind, TransportEndpointFailure, TransportEndpointFailureKind,
    TransportEndpointReceipt, TransportEndpointRejectionCategory, TransportGroupSync,
    TransportPublishReport, TransportPublishRequest, TransportPublishTarget, TransportReadBack,
    WelcomeSizeCheck,
};
use futures::stream::FuturesUnordered;
use futures::{FutureExt, StreamExt};
use marmot_forensics::v5 as audit_v5;
use marmot_forensics::{
    AuditEventContext, AuditEventKind, AuditRecord, AuditTransportWire, ForensicRecorder,
    MessageArtifactKind, PendingCommitChange, PublishRelayFailure, SharedRecorder,
};
use sha2::{Digest, Sha256};

use crate::error::{AccountError, AccountResult};
use crate::key_package::{
    KeyPackagePublication, KeyPackagePublishError, KeyPackagePublishReceipt, KeyPackagePublisher,
    KeyPackageSlotWithdrawal, NoopKeyPackagePublisher,
};
use crate::routing::{
    StaticTransportRouting, TransportRoutingPolicy, publish_target_group_id, publish_target_kind,
    publish_target_relay_urls, size_check_endpoints,
};
use crate::session::{
    AccountDeviceSession, CanonicalGroupMembership, CreateGroupEffects, DetachedWelcomeHolds,
    FoundingInlineMeasurement, GroupAuthorityView, GroupPushV2Context, HydrationProgress,
    IngestEffects, KeyPackageMetadata, KeyPackageRequirements, PublishWork,
    PushRecordV2VerificationInput, QueuedIntentRef, RatchetTreeFetchInspection,
    RejoinRatchetTreeResolution, SessionConfig, SessionEffects, SessionError, SessionOpenTimings,
    SessionPreparedFoundingCreate, SessionRatchetTreeCustody, SessionResult, SignedPushRecordV2,
    VerifiedPushRecordV2, WelcomeHold, WelcomeWithdrawal, key_package_recipients,
};
use crate::time::{
    EntropySource, MonotonicClock, OsEntropy, SystemMonotonicClock, SystemWallClock, WallClock,
};

mod account_devices_activation;
mod device_roster;
pub use device_roster::{DeviceRosterEdit, DeviceRosterEditBlocked, DeviceSelfReport};
mod device_tag_key;
mod fanout_tails;
pub use fanout_tails::{CompletedOutboundFanoutTail, PreparedOutboundFanoutTail};
use fanout_tails::{
    DetachedFanoutTarget, DetachedPublishFuture, FanoutStep, OutboundPublishFuture,
    SizeCheckFuture, apply_outbound_fanout_target_result, drain_ready_sending_now,
    poll_fanout_steps, spawn_detached_publish,
};
mod frozen_fanout;
use frozen_fanout::{
    CommitWelcomeSeals, FanoutRetirement, PendingFanoutContinuation, QueuedSealRefusal,
    SealRollbackBatch, SealRollbackDelivery, commit_refusal_of, exponential_retry_delay_ms,
    fanout_retirement, frozen_fanout_report, is_secondary_retention_expired,
    publish_error_reached_no_relay,
};
mod group_mutations;
use group_mutations::log_refused_welcome_bind;
pub use group_mutations::{PreparedSessionCommit, PreparedSessionSend};
mod key_package_lifecycle;
pub use key_package_lifecycle::KeyPackageCatchUpPlan;
use key_package_lifecycle::{
    KeyPackagePreparationMode, effective_slot_withdrawn_at, has_newly_authorized_pending_target,
    is_stale_key_package_replay, key_package_refresh_next_due, withdrawn_with_slot,
};
mod legacy_fanout;
use legacy_fanout::{
    CompletedWelcomePublish, LegacyPublishCompletion, PreparedLegacyPublish,
    PreparedLegacyPublishAttempt, PreparedWelcomePublish, PublishStatus, WelcomePublishMetadata,
    WelcomeTaskRun, accepted_fanout_targets, persist_higher_pow_wrap,
    transport_fanout_target_retry_due, transport_retry_delay_ms, welcome_recipient,
};
pub use legacy_fanout::{CompletedWelcomePublishTask, PreparedWelcomePublishTask};
mod maintenance_due;
pub use maintenance_due::MaintenanceDue;
mod maintenance_runner;
pub use maintenance_runner::{MaintenanceActivity, MaintenanceAttemptDuration, MaintenanceTiming};
use maintenance_runner::{OpenObligationGroups, obligation_open};
mod own_slot;
pub use own_slot::{ForeignSlotOutcome, ForeignSlotPublication};
mod private_key_packages;
mod query_state;
mod ratchet_tree_delivery;
pub use ratchet_tree_delivery::{InlineWelcomeDecision, QUEUED_RATCHET_TREE_UPLOAD_MAX_ATTEMPTS};
mod reinit_auto_upgrade;
pub use reinit_auto_upgrade::{ReInitAutoUpgradeTiers, reinit_upgrade_target};
mod removed_device_slot;
mod removed_slot_expiry;
mod sibling_recovery;
pub use sibling_recovery::{SiblingRecoveryCommitStatus, SiblingRecoveryPublishOutcome};
mod sign_in_rejection;
mod slot_announcement;
mod welcome_audit;
mod welcome_delivery;
mod welcome_outcomes;
mod welcome_pow;
mod welcome_relays;
mod welcome_routes;
use welcome_audit::{InviteRefusal, V5WelcomePass, WelcomePassAuditOutcome};
pub use welcome_outcomes::{INVITE_DELIVERY_RETENTION_SECS, WelcomeDeliveryOutcome};
use welcome_relays::{
    RelayPublish, RemainingPass, RemainingWelcomeSends, join_relay_answers, relay_sends, until_met,
};
pub use welcome_routes::{WelcomeRouteLookup, WelcomeRouteLookupPlan};

const TRACE_TARGET: &str = "marmot_session::runtime";
const WELCOME_PUBLISH_CONCURRENCY: usize = 8;
const KEY_PACKAGE_MAX_FUTURE_SKEW_SECS: u64 = 5 * 60;
/// A device republishes its KeyPackage slot at least weekly while it runs, so
/// an inviter can tell a device that still exists from one that was
/// uninstalled (`foundation/key-packages.md`, "Refreshing a slot"). Each
/// refresh falls due a sampled interval after publication, which spreads
/// devices that published together across a day.
const KEY_PACKAGE_REFRESH_MIN_SECS: u64 = 6 * 24 * 60 * 60;
const KEY_PACKAGE_REFRESH_MAX_SECS: u64 = 7 * 24 * 60 * 60;
/// Delay range before automatically replacing a KeyPackage consumed by a
/// Welcome, breaking immediate post-Welcome `kind:30443` relay timing
/// correlation without delaying urgent expiry, capability, or compromise
/// replacements. Kept inside the 35 s third-attempt window of
/// `reserve_reinvite_lookup` (`[5 s, 30 s, 120 s, ...]`) so stranded-joiner
/// automatic re-invitations do not slip into multi-minute backoff.
pub(super) const KEY_PACKAGE_CONSUMED_REPLACEMENT_JITTER_MIN_SECS: u64 = 5;
pub(super) const KEY_PACKAGE_CONSUMED_REPLACEMENT_JITTER_MAX_SECS: u64 = 25;
/// `last_failure_code` of a pending replacement whose signed bytes the
/// publisher refused as unusable.
const KEY_PACKAGE_ARTIFACT_UNUSABLE: &str = "artifact_unusable";
/// The build recorded in
/// [`KeyPackageLifecycleState::unusable_artifact_replaced_by`].
const KEY_PACKAGE_SIGNING_BUILD: &str = env!("CARGO_PKG_VERSION");
const MAINTENANCE_EOSE_TIMEOUT_SECS: u64 = 5 * 60;
const MAINTENANCE_POST_EOSE_GRACE_SECS: u64 = 15;
const MAINTENANCE_QUIET_SECS: u64 = 60;
/// Above this member count, post-join contention jitter scales with group size
/// so large-group joiners do not collide inside the 30 s small-group window
/// (mdk#2102).
const POST_JOIN_JITTER_SCALE_THRESHOLD: usize = 10;
const POST_JOIN_JITTER_PER_MEMBER_MS: u64 = 3_000;
const POST_JOIN_JITTER_SCALED_MAX_MS: u64 = 15 * 60 * 1_000;
/// If a large-group post-join `Jitter` deadline expired more than this long ago
/// (for example while the process or relay was down), re-arm it on reopen
/// instead of firing all expired joiners simultaneously at t = 0 (mdk#2102).
const POST_JOIN_STALE_JITTER_GRACE_SECS: u64 = 30;
/// Maximum brand-new `SelfUpdate` commits generated in one
/// [`AccountDeviceRuntime::run_due_maintenance_holding`] pass. When many
/// obligations fall due together (for example after an upgrade or device
/// suspend), leaving excess due obligations untouched lets the host's
/// maintenance schedule pace them across subsequent passes instead of firing
/// an unbounded burst of commits at once.
const MAX_SELF_UPDATES_PER_PASS: usize = 2;
/// How long a maintenance `SelfUpdate` every relay refused for its size waits
/// before building again (mdk#4282). Its UpdatePath only shrinks when other
/// members' commits fill in the tree, and each of those already brings the
/// obligation back to `Quiet`; this bounds the wait when a relay's limit
/// changes instead.
const OVERSIZED_SELF_UPDATE_RETRY_SECS: u64 = 60 * 60;
const PERIODIC_MIN_SECS: u64 = 24 * 24 * 60 * 60;
const PERIODIC_MAX_SECS: u64 = 36 * 24 * 60 * 60;
const COMPONENT_MIGRATION_RECHECK: Duration = Duration::from_secs(10 * 60);
/// The upper bound of the random delay before an automatic account-devices
/// activation (`runtime/account_devices_activation.rs`).
const ACCOUNT_DEVICES_ACTIVATION_DELAY_MAX_SECS: u64 = 15 * 60;
/// The upper bound of each random delay before an automatic `ReInit`
/// request or Commit (`runtime/reinit_auto_upgrade.rs`).
const REINIT_AUTO_UPGRADE_DELAY_MAX_SECS: u64 = 15 * 60;
const TRANSPORT_FANOUT_RETENTION_SECS: u64 = 24 * 60 * 60;
/// How long a due self-update waits for the group's previous commit to reach
/// every group relay (mdk#2255). The owed relays keep being retried, backing
/// off to once an hour, so the bound gives an unreachable relay several
/// retries without letting a dead one suppress key rotation.
const COMMIT_DELIVERY_SELF_UPDATE_HOLD_SECS: u64 = 60 * 60;
const FROZEN_FANOUT_AMBIGUOUS_RETRY_BASE_MS: u64 = 30 * 1_000;
const FROZEN_FANOUT_AMBIGUOUS_RETRY_MAX_MS: u64 = 60 * 60 * 1_000;
/// A relay that proved it never accepted the event retries promptly on its
/// first attempt (`5s`, aligned with the adapter's reconnect interval) and
/// then backs off exponentially (`5s -> 10s -> 20s -> ... -> 1h`) so dead or
/// retired relays cannot spin forever at 5-second intervals. Restored
/// connectivity clears `target_last_attempt_at_ms` for an immediate wake.
const FROZEN_FANOUT_UNAVAILABLE_RETRY_BASE_MS: u64 = 5 * 1_000;
const FROZEN_FANOUT_UNAVAILABLE_RETRY_MAX_MS: u64 = 60 * 60 * 1_000;
/// Maximum catch-up retention window for secondary relays on an
/// already-confirmed commit or already-accepted application message, measured
/// from first acceptance so commits that waited offline before confirming keep
/// the full secondary catch-up window. Unconfirmed (`Pending`) commits NEVER
/// expire under this TTL.
const FROZEN_FANOUT_SECONDARY_RETENTION_MS: u64 = TRANSPORT_FANOUT_RETENTION_SECS * 1_000;
/// How long after a pending commit's first send attempt it is only resent
/// (mdk#2332). From then on, each retry of a relay that may hold it reads the
/// commit back from that relay first; one that returns it acknowledges it. A
/// commit that reached no relay is given up from then on, once the device is
/// online (see `AccountDeviceRuntime::abandon_unsent_pending_commit`).
const PENDING_COMMIT_READ_BACK_AFTER_MS: u64 = 10 * 60 * 1_000;
/// How often a pending commit past the bound that reached no relay is read
/// back from its relays to learn whether the device can reach any of them
/// (mdk#2332).
const PENDING_COMMIT_REACHABILITY_READ_INTERVAL_MS: u64 = 60 * 60 * 1_000;

type PublicationProgressObserver =
    Arc<dyn Fn(GroupAuthorityView<'_>, &PublishedApplicationMessage) + Send + Sync>;
type RelayWaitYield = futures::future::Shared<futures::future::BoxFuture<'static, ()>>;
#[derive(Clone)]
struct PublicationProgress {
    observe: PublicationProgressObserver,
    relay_wait_yield: RelayWaitYield,
    defer_outbound_on_yield: bool,
}
type PublicationProgressSlot = Arc<std::sync::Mutex<Option<PublicationProgress>>>;

/// Restores the previous observer and yield signal when a pass ends, also
/// when its future is dropped. Passes nest, so the inner guard drops first.
#[must_use = "the pass ends when this drops"]
pub struct PublicationProgressGuard {
    slot: PublicationProgressSlot,
    previous: Option<PublicationProgress>,
}

impl Drop for PublicationProgressGuard {
    fn drop(&mut self) {
        *self.slot.lock().unwrap_or_else(|error| error.into_inner()) = self.previous.take();
    }
}

pub struct AccountDeviceRuntime<A, R = StaticTransportRouting, K = NoopKeyPackagePublisher> {
    session: AccountDeviceSession,
    /// This runtime's clone of the session's audit recorder.
    audit: SharedRecorder,
    adapter: A,
    routing: R,
    key_packages: K,
    wall_clock: Arc<dyn WallClock>,
    monotonic_clock: Arc<dyn MonotonicClock>,
    entropy: Arc<dyn EntropySource>,
    maintenance_timing: MaintenanceTiming,
    maintenance_paused_watch: tokio::sync::watch::Sender<bool>,
    /// Commits noted before their Welcome seal. They stay here until returned
    /// to a caller, durably staged for fanout, or rolled back. Maintenance
    /// rolls back any commit left here when a call is dropped.
    sealing_commits: Vec<PendingStateRef>,
    queued_seal_refusals: HashMap<PendingStateRef, QueuedSealRefusal>,
    /// A maintenance pass can be dropped after a rollback has returned its
    /// effects. Retain them until a pass can deliver them to the host.
    seal_rollback_batch: Option<Arc<std::sync::Mutex<SealRollbackBatch>>>,
    /// The exact Welcome bytes shown to a caller at prepare time. Keep the
    /// native rows unsealed until the first commit fanout is also durable.
    prepared_welcome_seals: HashMap<PendingStateRef, CommitWelcomeSeals>,
    /// This runtime was asked to withdraw the device's slot for sign-out, so
    /// it publishes nothing more, whether or not a relay accepted. The next
    /// runtime for the account republishes.
    key_package_slot_withdrawn: bool,
    /// The device group this device announces its KeyPackages in before it
    /// publishes them (mdk#2628 3.4). The host sets it; `None` publishes as
    /// a device with no device group does.
    key_package_announcement_group: Option<GroupId>,
    /// When this runtime first saw its own device-group leaf advertise a
    /// secondary suite it has never published a KeyPackage in, per device
    /// group and suite (#3973). Its first KeyPackage there waits
    /// `SECONDARY_ADVERTISEMENT_DWELL_SECS` from then; see
    /// `runtime/slot_announcement.rs`. A restart waits again.
    secondary_advertised_since: std::sync::Mutex<HashMap<(GroupId, u16), Timestamp>>,
    /// Per-(ciphersuite, consumed_key_package_ref) jittered replacement deadline
    /// for a KeyPackage consumed by a Welcome, breaking immediate post-Welcome
    /// `kind:30443` relay correlation. Ephemeral; resampled after a restart if
    /// the consumed KeyPackage has not been replaced yet.
    consumed_key_package_replacement_due: std::sync::Mutex<HashMap<(u16, Vec<u8>), Timestamp>>,
    /// Every publication of this device's own at or before this time is to
    /// be replaced, per ciphersuite: the slot served a newer one it did not
    /// make (mdk#2628 3.4). See `runtime/own_slot.rs`.
    slot_superseded_through: BTreeMap<u16, Timestamp>,
    /// In-memory retry backoff `(attempt_count, next_retry_at)` for disabled
    /// secondary KeyPackage slot withdrawals that no endpoint accepted yet.
    disabled_secondary_withdrawal_retry: BTreeMap<u16, (u32, Timestamp)>,
    /// What this device says about itself in its roster entry there (mdk#2628
    /// 3.6); every announcement writes it too.
    device_self_report: DeviceSelfReport,
    /// The device group this device tags its KeyPackages and leaves from
    /// (mdk#2628 3.1d), as the host last named it to the engine.
    device_tag_group: Option<GroupId>,
    maintenance_activity: std::sync::Mutex<MaintenanceActivity>,
    maintenance_quiet_monotonic: HashMap<cgka_traits::MessageId, Duration>,
    /// Large-group post-join obligations whose stale persisted `Jitter` deadline
    /// has already been re-armed once in this runtime incarnation (mdk#2102).
    rearmed_stale_jitter: HashSet<cgka_traits::MessageId>,
    /// Monotonic time each group's own-leaf currency, and its eligibility
    /// for automatic account-devices activation, were last read from the
    /// engine. The per-tick sweep reads them at most every
    /// [`COMPONENT_MIGRATION_RECHECK`] unless a stored due time arrived.
    component_migration_checked_at: HashMap<GroupId, Duration>,
    account_devices_activation: account_devices_activation::AccountDevicesActivation,
    /// Which groups this device upgrades with an automatic `ReInit`
    /// (`runtime/reinit_auto_upgrade.rs`). The host sets it; off by default.
    reinit_auto_upgrade_tiers: ReInitAutoUpgradeTiers,
    /// Why the host holds automatic upgrades to a post-quantum suite, if it
    /// does (`runtime/reinit_auto_upgrade.rs`). In memory only.
    post_quantum_upgrade_hold: Option<&'static str>,
    /// The latest received `kind 462` per group that this device owes a
    /// `kind 463` answer to. In memory only: the admin asks again.
    reinit_offers_owed: HashMap<GroupId, reinit_auto_upgrade::OwedReInitOffer>,
    /// Whether a `ReInit` Phase 2 this device owes may be outstanding: read
    /// from the engine's settled tombstones when the runtime is built, then
    /// set by a group settling `Reinitialized` or a Phase 2 or read failing.
    reinit_phase2_owed: bool,
    /// Optional host-supplied uploader for out-of-band encrypted ratchet-tree
    /// blobs (`0xF2E1`). When present, all Welcome producers (founding create,
    /// direct & engine-queued invites, `ReInit` Phase 2, and
    /// `AddOwnAccountDevices`) share one Policy A tree-delivery coordinator.
    ratchet_tree_uploader: Option<Arc<dyn cgka_traits::RatchetTreeBlobUploader>>,
    /// Active inline-Welcome threshold in bytes (defaults to
    /// [`cgka_traits::RATCHET_TREE_INLINE_THRESHOLD_BYTES`] = 64 KiB).
    ratchet_tree_inline_threshold_bytes: usize,
    /// In-memory (per-process) Blossom upload retry backoff & attempt count
    /// for drained `Invite` / `AddOwnAccountDevices` commits whose upload
    /// failed without explicit relay admission for inline fallback. Resets on
    /// restart so a relaunched client recovers immediately if Blossom returns.
    queued_ratchet_tree_upload_backoff:
        HashMap<cgka_traits::MessageId, ratchet_tree_delivery::QueuedRatchetTreeUploadBackoff>,
    /// Secondary maintenance writes must not discard committed session effects.
    /// Keep their group-scoped reconciliation owned until a quiet retry succeeds.
    pending_leaf_reconciliations: HashMap<GroupId, Option<Timestamp>>,
    /// The publish handle detached waves run on, while the host runs every
    /// Welcome wave itself (`set_detached_welcome_waves`).
    detached_welcome_adapter: Option<Arc<dyn TransportAdapter>>,
    /// Waves prepared while detached, reserved and waiting for the host to
    /// take them (`take_prepared_welcome_tasks`).
    prepared_welcome_tasks: Vec<PreparedWelcomePublishTask>,
    /// The publish handle detached secondary outbound-fanout tails run on
    /// (`set_detached_outbound_fanout_tails`).
    detached_fanout_tails_adapter: Option<Arc<dyn TransportAdapter>>,
    /// In-flight secondary target indices owned by a detached tail per
    /// frozen `OutboundFanout` message id (`fanout_tails`).
    detached_outbound_fanout_tails: HashMap<cgka_traits::MessageId, Vec<usize>>,
    /// Secondary outbound-fanout tails detached after quorum and waiting for
    /// the host to take them (`take_prepared_outbound_fanout_tails`).
    prepared_outbound_fanout_tails: Vec<PreparedOutboundFanoutTail>,
    /// Accepted application messages whose fanouts stay until the host
    /// releases them (`hold_published_app_message`), each with the
    /// acknowledgement that waits for the release.
    held_published_app_messages:
        std::sync::Mutex<HashMap<(GroupId, String), Option<PublishedApplicationMessage>>>,
    /// Outbound Welcomes, staged or owed, that no attempt record holds yet,
    /// in the order this runtime met them. Maintenance publishes each once it
    /// is owed (see `welcome_delivery`).
    watched_welcomes: Vec<cgka_traits::MessageId>,
    /// Retained Welcomes this process noted, each read once
    /// ([`Self::note_retained_welcomes`]).
    v5_prepared_welcomes: HashSet<cgka_traits::MessageId>,
    /// Welcomes whose withdrawal `withdraw_welcome` recorded, so the
    /// watcher does not record it again.
    v5_withdrawn_welcomes: std::sync::Mutex<HashSet<cgka_traits::MessageId>>,
    /// Welcomes whose expiry notice and row this process recorded while the
    /// write marking that done has not landed yet, so a retry only writes it.
    v5_expired_welcomes: std::sync::Mutex<HashSet<cgka_traits::MessageId>>,
    /// Whether this process has searched every group for unrecorded Welcome
    /// expiries (see `welcome_delivery`), and the groups that search, or a
    /// retry of it, could not read: each later pass reads them again.
    welcome_expiries_read: bool,
    unread_expiry_groups: Vec<GroupId>,
    /// Welcomes a withdrawal or a redelivery marked expired whose record
    /// could not be written then; the next pass watches them, so the record
    /// is retried before the next start.
    expiries_to_record: std::sync::Mutex<Vec<cgka_traits::MessageId>>,
    /// The `(group, recipient)` pairs whose Welcome delivery state changed
    /// and that no host has taken yet (`take_welcome_delivery_changes`).
    welcome_delivery_changes: std::sync::Mutex<Vec<(GroupId, MemberId)>>,
    /// Recipients whose last Welcome publish found no inbox route, paced so
    /// maintenance does not prepare their Welcomes on every pass (see
    /// `welcome_routes`).
    welcome_route_retries: std::sync::Mutex<welcome_routes::WelcomeRouteRetries>,
    /// Whether the store has been read for `watched_welcomes`: the startup
    /// pass reads it, or else the first maintenance pass.
    welcome_store_read: bool,
    /// Groups that read skipped because they were not live. Maintenance
    /// reads each once it is.
    unread_welcome_groups: Vec<GroupId>,
    /// Test-only fault injection: while armed, the finish stage of a prepared
    /// legacy publish for this message id fails with a transient storage
    /// error. Never set by production code.
    finish_stage_failure: Option<cgka_traits::MessageId>,
    publication_progress: PublicationProgressSlot,
    recovery_turn: Vec<storage_sqlite::GroupRecoveryRecord>,
    /// `Unrecoverable` groups currently deferred from `#2672` NIP-59 (`kind 1159`)
    /// recovery while the trusted device-group `KIND_SIBLING_RECOVERY` (`479`)
    /// fast-path attempts healing first.
    sibling_recovery_deferred_groups: HashSet<GroupId>,
}

impl<A, R, K> AccountDeviceRuntime<A, R, K>
where
    A: TransportAdapter,
    R: TransportRoutingPolicy,
    K: KeyPackagePublisher,
{
    /// Open the account-device session from `config`, then build the
    /// transport half with `transport`, which runs only once the session is
    /// open, and drive the session over it. This is the only production way
    /// in: the host reaches the session through this runtime's methods.
    ///
    /// The session opens first because a host's transport can have effects
    /// when it is built, such as registering the account's delivery route; a
    /// failed open must not leave them behind.
    pub fn open<E>(
        config: SessionConfig,
        transport: impl FnOnce() -> Result<(A, R, K), E>,
    ) -> Result<Self, E>
    where
        E: From<SessionError>,
    {
        let maintenance_sources = config.maintenance_sources_pair();
        let session = AccountDeviceSession::open(config)?;
        let (adapter, routing, key_packages) = transport()?;
        let (wall_clock, entropy) = maintenance_sources.unwrap_or_else(|| {
            (
                Arc::new(SystemWallClock) as Arc<dyn WallClock>,
                Arc::new(OsEntropy) as Arc<dyn EntropySource>,
            )
        });
        Ok(Self::with_session_and_sources(
            session,
            adapter,
            routing,
            key_packages,
            wall_clock,
            entropy,
        ))
    }

    /// Drive a session the caller opened. Tests open the session themselves
    /// to set up scenarios.
    #[cfg(any(test, feature = "test-support"))]
    pub fn new(session: AccountDeviceSession, adapter: A, routing: R, key_packages: K) -> Self {
        Self::with_session_and_sources(
            session,
            adapter,
            routing,
            key_packages,
            Arc::new(SystemWallClock),
            Arc::new(OsEntropy),
        )
    }

    fn with_session_and_sources(
        session: AccountDeviceSession,
        adapter: A,
        routing: R,
        key_packages: K,
        wall_clock: Arc<dyn WallClock>,
        entropy: Arc<dyn EntropySource>,
    ) -> Self {
        // A restart leaves only the engine's tombstone to say a Phase 2 is
        // owed; an unreadable answer counts as owed so maintenance retries.
        let reinit_phase2_owed = session
            .reinit_phase2_owed_group_ids()
            .map_or(true, |owed| !owed.is_empty());
        Self {
            audit: session.audit_recorder().clone(),
            session,
            adapter,
            routing,
            key_packages,
            wall_clock,
            monotonic_clock: Arc::new(SystemMonotonicClock::default()),
            entropy,
            maintenance_timing: MaintenanceTiming::default(),
            maintenance_paused_watch: tokio::sync::watch::channel(false).0,
            sealing_commits: Vec::new(),
            queued_seal_refusals: HashMap::new(),
            seal_rollback_batch: None,
            prepared_welcome_seals: HashMap::new(),
            key_package_slot_withdrawn: false,
            key_package_announcement_group: None,
            secondary_advertised_since: std::sync::Mutex::new(HashMap::new()),
            consumed_key_package_replacement_due: std::sync::Mutex::new(HashMap::new()),
            slot_superseded_through: BTreeMap::new(),
            disabled_secondary_withdrawal_retry: BTreeMap::new(),
            device_self_report: DeviceSelfReport::default(),
            device_tag_group: None,
            maintenance_activity: std::sync::Mutex::new(MaintenanceActivity::default()),
            maintenance_quiet_monotonic: HashMap::new(),
            rearmed_stale_jitter: HashSet::new(),
            component_migration_checked_at: HashMap::new(),
            account_devices_activation: Default::default(),
            reinit_auto_upgrade_tiers: ReInitAutoUpgradeTiers::default(),
            post_quantum_upgrade_hold: None,
            reinit_offers_owed: HashMap::new(),
            reinit_phase2_owed,
            ratchet_tree_uploader: None,
            ratchet_tree_inline_threshold_bytes: cgka_traits::RATCHET_TREE_INLINE_THRESHOLD_BYTES,
            queued_ratchet_tree_upload_backoff: HashMap::new(),
            pending_leaf_reconciliations: HashMap::new(),
            detached_welcome_adapter: None,
            prepared_welcome_tasks: Vec::new(),
            detached_fanout_tails_adapter: None,
            detached_outbound_fanout_tails: HashMap::new(),
            prepared_outbound_fanout_tails: Vec::new(),
            held_published_app_messages: std::sync::Mutex::new(HashMap::new()),
            watched_welcomes: Vec::new(),
            v5_prepared_welcomes: HashSet::new(),
            v5_withdrawn_welcomes: std::sync::Mutex::new(HashSet::new()),
            v5_expired_welcomes: std::sync::Mutex::new(HashSet::new()),
            welcome_expiries_read: false,
            unread_expiry_groups: Vec::new(),
            expiries_to_record: std::sync::Mutex::new(Vec::new()),
            welcome_delivery_changes: std::sync::Mutex::new(Vec::new()),
            welcome_route_retries: std::sync::Mutex::default(),
            welcome_store_read: false,
            unread_welcome_groups: Vec::new(),
            finish_stage_failure: None,
            publication_progress: Arc::new(std::sync::Mutex::new(None)),
            recovery_turn: Vec::new(),
            sibling_recovery_deferred_groups: HashSet::new(),
        }
    }

    /// Test-only hook: arm a one-message finish-stage failure so tests can
    /// exercise reconciliation of already-exposed publishes. Not a production
    /// entry point; hidden from the public API docs.
    #[doc(hidden)]
    pub fn arm_finish_stage_failure(&mut self, message_id: cgka_traits::MessageId) {
        self.finish_stage_failure = Some(message_id);
    }

    pub fn with_maintenance_sources(
        mut self,
        wall_clock: Arc<dyn WallClock>,
        monotonic_clock: Arc<dyn MonotonicClock>,
        entropy: Arc<dyn EntropySource>,
    ) -> Self {
        self.session.set_founding_welcome_clock(wall_clock.clone());
        self.wall_clock = wall_clock;
        self.monotonic_clock = monotonic_clock;
        self.entropy = entropy;
        self
    }

    /// Replace the monotonic clock in place, for tests that drive a worker
    /// which owns its runtime.
    #[cfg(any(test, feature = "test-support"))]
    pub fn set_monotonic_clock_for_test(&mut self, monotonic_clock: Arc<dyn MonotonicClock>) {
        self.monotonic_clock = monotonic_clock;
    }

    /// Replace the maintenance scheduling windows. Production runtimes keep
    /// [`MaintenanceTiming::default`]; this exists for test harnesses only.
    pub fn with_maintenance_timing(mut self, timing: MaintenanceTiming) -> Self {
        self.maintenance_timing = timing;
        self
    }

    pub fn maintenance_timing(&self) -> MaintenanceTiming {
        self.maintenance_timing
    }

    /// The session itself, for tests that drive it directly.
    #[cfg(any(test, feature = "test-support"))]
    pub fn session(&self) -> &AccountDeviceSession {
        &self.session
    }

    /// The session itself, for tests that drive it directly.
    #[cfg(any(test, feature = "test-support"))]
    pub fn session_mut(&mut self) -> &mut AccountDeviceSession {
        &mut self.session
    }

    /// Inject a one-shot storage lookup failure in `create_effects` when
    /// reading persisted external ratchet-tree references for a founding create.
    #[cfg(feature = "test-support")]
    pub fn fail_next_founding_welcome_ref_lookup_for_test(&mut self) {
        self.session
            .fail_next_founding_welcome_ref_lookup_for_test();
    }

    /// The account-device's audit recorder. A host takes its own clone to
    /// record, rotate and finish the log without going through this runtime.
    pub fn audit_recorder(&self) -> &SharedRecorder {
        &self.audit
    }

    fn record_audit_event(
        &self,
        group_id: Option<&GroupId>,
        context: Option<AuditEventContext>,
        kind: AuditEventKind,
    ) {
        let mut record = AuditRecord::new(
            group_id.map(|group_id| hex::encode(group_id.as_slice())),
            kind,
        );
        record.context = context;
        self.audit.record(record);
    }

    /// Audit how one of this account's pending commits changed (mdk#3460):
    /// the commit by its message id, and how long since its first send
    /// attempt.
    fn record_pending_commit_change(
        &self,
        fanout: &OutboundFanout,
        context: Option<AuditEventContext>,
        change: PendingCommitChange,
        now_ms: u64,
    ) {
        let pending_secs = fanout
            .first_attempt_at_ms()
            .map_or(0, |first| now_ms.saturating_sub(first) / 1_000);
        self.record_audit_event(
            fanout.group_id(),
            context,
            AuditEventKind::PendingCommitChanged {
                change,
                msg_id: hex::encode(fanout.message_id().as_slice()),
                pending_secs,
            },
        );
    }

    /// Abandon a group locally without sending a leave or disband.
    pub fn forget_group_local(&mut self, group_id: &GroupId) -> AccountResult<bool> {
        self.forget_group_chain_local(group_id, &[])
    }

    /// Make detached Welcome starts wait asynchronously while the blocking
    /// writer holds the session's Welcome map. Keep this guard through
    /// [`Self::forget_group_chain_local`] and drop it before any other await:
    /// native selection and detached retries need the same gate.
    #[doc(hidden)]
    pub async fn pause_welcome_starts_for_forget(&mut self) -> futures::lock::OwnedMutexGuard<()> {
        self.session.lock_welcome_selection().await
    }

    /// Abandon a group and any extra wiped lineage hops locally in one durable
    /// wipe, collecting obligation, fanout, and Welcome ids across all hops
    /// before mutating storage so follow-up cleanup is infallible.
    pub fn forget_group_chain_local(
        &mut self,
        primary_group_id: &GroupId,
        extra_wiped_hops: &[GroupId],
    ) -> AccountResult<bool> {
        use cgka_traits::storage::{
            MaintenanceStorage as _, MessageStorage as _, OutboundFanoutStorage as _,
        };

        let mut all_hops = Vec::with_capacity(1 + extra_wiped_hops.len());
        all_hops.push(primary_group_id.clone());
        for hop in extra_wiped_hops {
            if !all_hops.contains(hop) {
                all_hops.push(hop.clone());
            }
        }

        // Capture group-owned ids across every hop before `session.forget_group_chain_local`
        // deletes the durable rows so message- and obligation-keyed runtime state is
        // scrubbed alongside group-keyed collections.
        let mut obligation_ids: HashSet<cgka_traits::MessageId> = HashSet::new();
        let mut fanout_ids: HashSet<cgka_traits::MessageId> = HashSet::new();
        for hop in &all_hops {
            match self
                .session
                .storage
                .list_maintenance_obligations_for_group(hop)
            {
                Ok(obligations) => obligation_ids.extend(obligations.into_iter().map(|ob| ob.id)),
                Err(cgka_traits::storage::StorageError::NotFound) => {}
                Err(error) => return Err(SessionError::from(error).into()),
            }
            match self.session.storage.list_outbound_fanouts_for_group(hop) {
                Ok(fanouts) => fanout_ids.extend(
                    fanouts
                        .into_iter()
                        .map(|fanout| fanout.message_id().clone()),
                ),
                Err(cgka_traits::storage::StorageError::NotFound) => {}
                Err(error) => return Err(SessionError::from(error).into()),
            }
        }
        for tail in &self.prepared_outbound_fanout_tails {
            if tail.group_id().is_some_and(|gid| all_hops.contains(gid)) {
                fanout_ids.insert(tail.message_id().clone());
            }
        }
        let mut candidate_welcomes: HashSet<cgka_traits::MessageId> = HashSet::new();
        candidate_welcomes.extend(self.watched_welcomes.iter().cloned());
        candidate_welcomes.extend(self.v5_prepared_welcomes.iter().cloned());
        candidate_welcomes.extend(
            self.expiries_to_record
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .iter()
                .cloned(),
        );
        for ids in [&self.v5_withdrawn_welcomes, &self.v5_expired_welcomes] {
            candidate_welcomes.extend(
                ids.lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .iter()
                    .cloned(),
            );
        }
        let mut welcome_ids: HashSet<cgka_traits::MessageId> = HashSet::new();
        for id in candidate_welcomes {
            match self.session.storage.get_message(&id) {
                Ok(record) if all_hops.contains(&record.group_id) => {
                    welcome_ids.insert(id);
                }
                Ok(_) | Err(cgka_traits::storage::StorageError::NotFound) => {}
                Err(error) => return Err(SessionError::from(error).into()),
            }
        }

        let forgotten = self
            .session
            .forget_group_chain_local(primary_group_id, extra_wiped_hops)?;
        for hop in &all_hops {
            self.pending_leaf_reconciliations.remove(hop);
            self.component_migration_checked_at.remove(hop);
            self.account_devices_activation.forget_group(hop);
            self.reinit_offers_owed.remove(hop);
        }
        self.unread_welcome_groups
            .retain(|id| !all_hops.contains(id));
        self.unread_expiry_groups
            .retain(|id| !all_hops.contains(id));
        self.recovery_turn
            .retain(|record| !all_hops.contains(&record.group_id));
        self.maintenance_quiet_monotonic
            .retain(|id, _| !obligation_ids.contains(id));
        self.prepared_outbound_fanout_tails.retain(|tail| {
            !tail.group_id().is_some_and(|gid| all_hops.contains(gid))
                && !fanout_ids.contains(tail.message_id())
        });
        self.detached_outbound_fanout_tails
            .retain(|id, _| !fanout_ids.contains(id));
        self.held_published_app_messages()
            .retain(|(group_id, _), _| !all_hops.contains(group_id));
        self.watched_welcomes.retain(|id| !welcome_ids.contains(id));
        self.v5_prepared_welcomes
            .retain(|id| !welcome_ids.contains(id));
        for ids in [&self.v5_withdrawn_welcomes, &self.v5_expired_welcomes] {
            ids.lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .retain(|id| !welcome_ids.contains(id));
        }
        self.expiries_to_record
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .retain(|id| !welcome_ids.contains(id));
        self.welcome_delivery_changes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .retain(|(id, _)| !all_hops.contains(id));
        Ok(forgotten)
    }
}

/// Must this maintenance tick leave the group behind `result` alone?
///
/// Every group-scoped engine read the sweep makes passes `ensure_group_live`,
/// which fails closed on a seeded-but-unhydrated copy (`GroupNotHydrated`) and
/// on a quarantined one (`UnknownGroup`). Both clear on someone else's
/// schedule — the embedder's hydration pipeline, the per-group repair surface —
/// so the work stays owed, `Ok(None)` means skip it this tick, and one such
/// group never aborts the sweep for every group behind it. Every other error
/// still propagates.
///
/// The `UnknownGroup` arm doubles as defense in depth for the epoch-manager
/// invariant that a quarantined group holds no epoch entry: if a failed
/// hydration ever left one behind, `live_group_ids` would list the group and
/// the sweep would meet it here.
fn skips_group_this_tick<T>(result: Result<T, SessionError>) -> AccountResult<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error)
            if matches!(
                error.as_engine_error(),
                EngineError::GroupNotHydrated(_) | EngineError::UnknownGroup(_)
            ) =>
        {
            tracing::debug!(
                target: TRACE_TARGET,
                method = "run_due_maintenance",
                error_kind = "group_not_live",
                "group maintenance remains retryable"
            );
            Ok(None)
        }
        Err(error) => Err(error.into()),
    }
}

fn publish_target_with_endpoints(
    target: &TransportPublishTarget,
    endpoints: Vec<TransportEndpoint>,
) -> TransportPublishTarget {
    match target {
        TransportPublishTarget::Group {
            group_id,
            transport_group_id,
            ..
        } => TransportPublishTarget::Group {
            group_id: group_id.clone(),
            transport_group_id: transport_group_id.clone(),
            endpoints,
        },
        TransportPublishTarget::Inbox { recipient, .. } => TransportPublishTarget::Inbox {
            recipient: recipient.clone(),
            endpoints,
        },
    }
}

fn ambiguous_endpoint_failure(endpoint: TransportEndpoint) -> TransportEndpointFailure {
    TransportEndpointFailure {
        pre_send: false,
        size_class: None,
        required_pow_difficulty: None,
        endpoint,
        reason: "publish acknowledgement unknown".into(),
        kind: TransportEndpointFailureKind::PossiblyExposed,
        rejection_category: None,
    }
}

fn new_fanout_target(endpoint: TransportEndpoint) -> TransportFanoutTarget {
    TransportFanoutTarget {
        endpoint,
        state: TransportFanoutAttemptState::Unattempted,
        attempt_count: 0,
        last_attempt_at: None,
        failure_code: None,
    }
}

pub(super) const TERMINAL_REJECTED_FAILURE_CODE: &str = "terminal_rejected";

fn fanout_target_settled(target: &TransportFanoutTarget) -> bool {
    matches!(
        target.state,
        TransportFanoutAttemptState::Accepted | TransportFanoutAttemptState::PolicyProhibited
    ) || (target.state == TransportFanoutAttemptState::AttemptedFailed
        && target.failure_code.as_deref() == Some(TERMINAL_REJECTED_FAILURE_CODE))
}

/// How long `message` had existed at `now`, from its outer `created_at`, for
/// the `publish_outcome` row. Retries resend the exact signed event, so this
/// grows with every retry of one publish (mdk#2256).
fn publish_event_age_secs(message: &TransportMessage, now: Timestamp) -> Option<u64> {
    Some(now.0.saturating_sub(message.timestamp.0))
}

/// Build the outbound transport wire envelope for a publish, from the message's
/// transport source and (for group messages) the transport-visible group id.
/// Transport-generic: the post-wrap relay event id and ephemeral pubkey are
/// produced inside the transport adapter and are intentionally not recorded
/// here.
fn publish_wire_metadata(message: &TransportMessage) -> AuditTransportWire {
    let transport_group_id = match &message.envelope {
        TransportEnvelope::GroupMessage { transport_group_id } => {
            Some(hex::encode(transport_group_id))
        }
        TransportEnvelope::Welcome { .. } => None,
    };
    AuditTransportWire {
        transport: Some(message.source.0.clone()),
        transport_group_id,
        ..Default::default()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccountDeviceEffects {
    /// Sum of local engine acceptance and application fanout journal preparation.
    /// Excludes relay I/O; a batch can stage sibling application messages.
    /// Present only when effects return; not propagated from absorbed batches.
    pub local_accept_duration: Option<Duration>,
    /// Publication and reconciliation duration for this send's effects batch.
    /// This is not a raw relay acknowledgement or recipient-delivery timestamp.
    pub publish_duration: Option<Duration>,
    pub events: Vec<GroupEvent>,
    pub queued: Vec<QueuedIntentRef>,
    pub pending_convergence: Vec<GroupId>,
    pub reports: Vec<TransportPublishReport>,
    /// Privacy-safe summaries separate MLS release from target fanout completion.
    pub fanout: Vec<OutboundFanoutOutcome>,
    pub failures: Vec<PublishFailure>,
    /// Exact signed events retained because publication completion is not yet
    /// known. This is a typed non-failure result: callers must not create a
    /// semantically new send to recover it.
    pub unresolved_publishes: Vec<UnresolvedPublish>,
    /// Application-message identity attached to unresolved publication so app
    /// consumers can keep exactly the affected local row in a sending state.
    pub unresolved_app_messages: Vec<UnresolvedApplicationMessage>,
    /// Application messages whose publication reached a definitive terminal
    /// failure, carrying the local app-event identity needed to invalidate only
    /// the affected optimistic projection.
    pub failed_app_messages: Vec<FailedApplicationMessage>,
    /// Application messages accepted by at least one transport endpoint,
    /// carrying source-state metadata captured by the exact MLS encryption
    /// operation and the adapter-visible transport id.
    pub published_app_messages: Vec<PublishedApplicationMessage>,
    /// Welcomes whose publish failed after their commit/create was already
    /// confirmed. Unlike `failures`, each entry carries the recipient and
    /// group so the caller can re-deliver the stored welcome via
    /// [`AccountDeviceRuntime::redeliver_welcome`] without re-committing.
    pub welcome_failures: Vec<WelcomeDeliveryFailure>,
    /// Own commits that convergence superseded during this batch, with what
    /// became of the intent behind each: re-queued for the next drain, or
    /// dropped with a stated reason (mdk#1734). Hosts surface these to the
    /// user; the original command already returned success.
    pub superseded_intents: Vec<SupersededIntentReport>,
    pub pending: Vec<PendingResolution>,
    pub maintenance_disposition: SendMaintenanceDisposition,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishedApplicationMessage {
    /// Immutable first durable acceptance observation; unavailable for legacy fanouts.
    pub publication_observation: Option<cgka_traits::PublicationObservation>,
    pub group_id: GroupId,
    pub app_event_id: String,
    pub message_id: cgka_traits::MessageId,
    pub source_epoch: EpochId,
    pub retention: cgka_traits::app_event::AppMessageRetentionDecision,
    pub authority: Option<cgka_traits::app_event::AppMessageAuthority>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FailedApplicationMessage {
    pub group_id: GroupId,
    pub app_event_id: String,
    pub message_id: cgka_traits::MessageId,
    pub reason: String,
}

impl AccountDeviceEffects {
    /// Append `other`, as a later publish's effects follow an earlier one's.
    pub fn extend(&mut self, other: Self) {
        self.absorb_account_effects(other);
    }

    fn absorb_session_effects(
        &mut self,
        effects: SessionEffects,
        queue: &mut VecDeque<PublishWork>,
    ) {
        self.events.extend(effects.events);
        self.queued.extend(effects.queued);
        self.pending_convergence.extend(effects.pending_convergence);
        queue.extend(effects.publish);
    }

    /// Append `other`'s effects after these, in order.
    pub fn absorb_account_effects(&mut self, mut other: AccountDeviceEffects) {
        self.events.append(&mut other.events);
        self.queued.append(&mut other.queued);
        self.pending_convergence
            .append(&mut other.pending_convergence);
        self.reports.append(&mut other.reports);
        self.fanout.append(&mut other.fanout);
        self.failures.append(&mut other.failures);
        self.unresolved_publishes
            .append(&mut other.unresolved_publishes);
        self.unresolved_app_messages
            .append(&mut other.unresolved_app_messages);
        self.failed_app_messages
            .append(&mut other.failed_app_messages);
        self.published_app_messages
            .append(&mut other.published_app_messages);
        self.welcome_failures.append(&mut other.welcome_failures);
        self.superseded_intents
            .append(&mut other.superseded_intents);
        self.pending.append(&mut other.pending);
        if other.maintenance_disposition
            == SendMaintenanceDisposition::PostJoinRotationPendingRetryable
        {
            self.maintenance_disposition = other.maintenance_disposition;
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountIngestEffects {
    pub outcome: IngestOutcome,
    /// The engine kept no durable trace of this delivery's transport object.
    /// Carried verbatim from the session's ingest effects.
    pub left_object_unpersisted: bool,
    pub effects: AccountDeviceEffects,
    /// Unsealed external-tree Welcome deferred for pre-fetch inspection and
    /// bounded off-worker fetch (`features/ratchet-tree-reference.md`).
    pub deferred_ratchet_tree_welcome: Option<cgka_traits::ingest::PeeledMessage>,
}

/// The account's transport fanouts and confirmed group evolutions, by group.
/// See [`AccountDeviceRuntime::group_maintenance_rows`].
#[derive(Debug, Default)]
pub struct GroupMaintenanceRows {
    /// Each group's fanouts, in storage order.
    fanouts: HashMap<GroupId, Vec<DurableTransportFanout>>,
    confirmed_evolutions: HashMap<GroupId, HashSet<cgka_traits::MessageId>>,
    /// Each group's stored commit refusals (mdk#2333).
    commit_refusals: HashMap<GroupId, Vec<CommitRefusal>>,
}

impl GroupMaintenanceRows {
    fn fanouts(&self, group_id: &GroupId) -> &[DurableTransportFanout] {
        self.fanouts.get(group_id).map_or(&[], Vec::as_slice)
    }

    fn commit_refusals(&self, group_id: &GroupId) -> &[CommitRefusal] {
        self.commit_refusals
            .get(group_id)
            .map_or(&[], Vec::as_slice)
    }
}

/// The wall-clock span over which a time-dependent answer holds without a
/// write (mdk#3273): from the clock reading it was computed at, until the
/// first later bound that changes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WallClockWindow {
    /// The clock reading the answer was computed at. A clock moved back
    /// before it can bring an expired bound back into force.
    pub from: Timestamp,
    /// When a bound passes and the answer can change; `None` when only a
    /// write can change it.
    pub until: Option<Timestamp>,
}

impl WallClockWindow {
    /// The window of an answer that depends on no clock reading.
    pub const ALWAYS: Self = Self {
        from: Timestamp(0),
        until: None,
    };

    /// Whether an answer computed in this window still holds at `now`.
    #[must_use]
    pub fn contains(&self, now: Timestamp) -> bool {
        self.from <= now && self.until.is_none_or(|until| now < until)
    }
}

/// A confirmed commit that some of its group relays have not accepted yet
/// (mdk#2255). See [`AccountDeviceRuntime::undelivered_commit`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UndeliveredCommit {
    pub message_id: cgka_traits::MessageId,
    /// When the first relay accepted the commit, which confirmed it.
    pub since: Timestamp,
    /// Relays still owed the exact commit.
    pub owed_endpoints: Vec<TransportEndpoint>,
    /// Relays that refused the commit for good, not yet acknowledged
    /// (mdk#2333). MDK will not deliver it there; members who read only those
    /// relays may not have it.
    pub refused_endpoints: Vec<RefusedTarget>,
    /// Relays the commit was published to.
    pub endpoint_count: usize,
}

/// The group's own commit that has not confirmed yet (mdk#2332). See
/// [`AccountDeviceRuntime::pending_commit`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingCommit {
    /// The commit: its frozen fanout's message id, which a not-delivered
    /// record names if the commit is later given up.
    pub message_id: cgka_traits::MessageId,
    /// Which call made it: a host's group change, or the queued intent it
    /// was drained from. `None` for a commit MDK made on its own, such as a
    /// scheduled self-update.
    pub origin: Option<cgka_traits::storage::ChangeOrigin>,
    /// The stable name of the change's kind, such as `update_group_data`,
    /// when `origin` is known and names it.
    pub intent_kind: Option<String>,
    /// When the first send attempt started, `None` before any has.
    pub first_attempt_at: Option<Timestamp>,
    pub state: PendingCommitState,
    /// Relays that may hold the commit without having acknowledged it. While
    /// any does, MDK never gives the commit up.
    pub unconfirmed_endpoints: Vec<TransportEndpoint>,
    /// Relays still owed the commit that it never reached.
    pub owed_endpoints: Vec<TransportEndpoint>,
    /// Each relay whose latest answer was final, with #2333's cause; such a
    /// relay can also be unconfirmed, from an earlier attempt.
    pub refused_endpoints: Vec<RefusedTarget>,
    /// Relays the commit was published to.
    pub endpoint_count: usize,
}

/// Where a pending commit stands (mdk#2332).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PendingCommitState {
    /// MDK is still sending it: its first attempt is less than ten minutes
    /// old (the bound past which it is read back), or no relay may hold it
    /// and MDK waits to reach one.
    Sending,
    /// Past that bound, some relay may hold it and none has acknowledged it.
    /// MDK keeps resending it, backing off to about hourly and reading it
    /// back from each such relay first, and never gives it up, since members
    /// may have seen it (mdk#1577).
    Stuck,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishFailure {
    pub message_id: cgka_traits::MessageId,
    pub reason: String,
    /// All-target size refusal on the observed attempt; absent for mixed or
    /// unknown outcomes. A legacy Welcome's earlier exposure can be unknown.
    /// This is not evidence of delivery or non-delivery and never ends retry work.
    pub oversized: Option<OversizedEvent>,
    /// The group has no relay this device may send to: the transport refused
    /// every target of a group send for the endpoint itself before sending
    /// anything, as the host-safety rule refuses a private-network relay
    /// (mdk#3276). Nothing was sent, and the outcome is final, since the
    /// transport refuses every attempt there (mdk#3305).
    pub no_usable_relay: bool,
}

pub use cgka_traits::OversizedArtifact;

/// The future `start` builds, boxed in this plain function, as
/// [`refuse_too_large`] boxes its own. Maintenance awaits each phase through
/// it: unboxed, every phase's future sat in the maintenance poll frame at once,
/// over a third of a MiB of a debug test thread's stack (mdk#2412).
#[inline(never)]
fn boxed<F: Future>(start: impl FnOnce() -> F) -> Pin<Box<F>> {
    Box::pin(start())
}

/// Privacy-safe explanation of an observed all-target size refusal, without
/// exact sizes, identifiers, relay details, or an inferred relay limit.
/// Frozen fanouts retain their strong exposure proof. Legacy Welcomes explain
/// the observed attempt: a crash or expired bookkeeping can hide earlier
/// exposure, so this does not prove non-delivery or authorize ending retries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OversizedEvent {
    pub artifact: OversizedArtifact,
    pub size_class: cgka_traits::EventSizeClass,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnresolvedPublishReason {
    AcknowledgementUnknown,
    RetryableUnavailable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnresolvedPublish {
    pub message_id: cgka_traits::MessageId,
    pub reason: UnresolvedPublishReason,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnresolvedApplicationMessage {
    pub group_id: GroupId,
    pub app_event_id: String,
    pub message_id: cgka_traits::MessageId,
    pub reason: UnresolvedPublishReason,
}

/// A Welcome still owed after a canonical create or confirmed evolution (mdk#352).
///
/// Pending does not prove whether the added member received it. Confirmed group
/// state is not rolled back; ordinary re-delivery remains owed. The wrapped Welcome stays available in the
/// engine's sent-message store under `message_id`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WelcomeDeliveryFailure {
    pub message_id: cgka_traits::MessageId,
    pub recipient: MemberId,
    /// From the already-known confirmation or stored sent-welcome record;
    /// best-effort.
    pub group_id: Option<GroupId>,
    pub reason: String,
    /// Coarse size refusal on the observed attempt. A legacy Welcome's earlier
    /// exposure can be unknown after a crash or expired bookkeeping. An absent
    /// value means Unknown; neither value proves delivery or non-delivery.
    pub size_class: Option<cgka_traits::EventSizeClass>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PendingResolution {
    Confirmed { pending: PendingStateRef },
    RolledBack { pending: PendingStateRef },
}

fn v5_endpoint_ref(endpoint: &TransportEndpoint) -> Option<audit_v5::EndpointRef> {
    // TransportEndpoint is supplied by the routing owner after canonical relay
    // URL normalization; preserve its path/query in the hash input.
    audit_v5::EndpointRef::from_normalized_url(&endpoint.0).ok()
}

fn v5_local_id(domain: &[u8], message_id: &[u8], ordinal: u32) -> audit_v5::LocalId {
    let mut hash = Sha256::new();
    hash.update(b"marmot-audit-local-id/v5\0");
    hash.update(domain);
    hash.update([0]);
    hash.update(message_id);
    hash.update(ordinal.to_be_bytes());
    hex::encode(&hash.finalize()[..16])
        .try_into()
        .expect("16-byte hash")
}

fn v5_failed_endpoint_result(
    failure: &TransportEndpointFailure,
) -> Option<audit_v5::EndpointResult> {
    let endpoint_ref = v5_endpoint_ref(&failure.endpoint)?;
    let rejection_category = failure
        .rejection_category
        .filter(|category| {
            !(failure.kind == TransportEndpointFailureKind::NotExposed
                && *category == TransportEndpointRejectionCategory::TooLarge)
                // V5 describes the cumulative outcome, not merely the last
                // refusal after an earlier uncertain attempt.
                && (failure.kind != TransportEndpointFailureKind::PossiblyExposed
                    || *category == TransportEndpointRejectionCategory::Error)
        })
        .map(|category| match category {
            TransportEndpointRejectionCategory::Duplicate => audit_v5::RejectionCategory::Duplicate,
            TransportEndpointRejectionCategory::Pow => audit_v5::RejectionCategory::Pow,
            TransportEndpointRejectionCategory::Blocked => audit_v5::RejectionCategory::Blocked,
            TransportEndpointRejectionCategory::RateLimited => {
                audit_v5::RejectionCategory::RateLimited
            }
            TransportEndpointRejectionCategory::Invalid => audit_v5::RejectionCategory::Invalid,
            TransportEndpointRejectionCategory::Error => audit_v5::RejectionCategory::Error,
            TransportEndpointRejectionCategory::Unsupported => {
                audit_v5::RejectionCategory::Unsupported
            }
            TransportEndpointRejectionCategory::AuthRequired => {
                audit_v5::RejectionCategory::AuthRequired
            }
            TransportEndpointRejectionCategory::Restricted => {
                audit_v5::RejectionCategory::Restricted
            }
            TransportEndpointRejectionCategory::TooLarge => audit_v5::RejectionCategory::Invalid,
        });
    let failure_kind = match failure.kind {
        TransportEndpointFailureKind::TerminalRejected => {
            audit_v5::EndpointFailureKind::TerminalRejected
        }
        TransportEndpointFailureKind::NotExposed => audit_v5::EndpointFailureKind::NotExposed,
        TransportEndpointFailureKind::PossiblyExposed => {
            audit_v5::EndpointFailureKind::PossiblyExposed
        }
        TransportEndpointFailureKind::RetryableUnavailable => {
            audit_v5::EndpointFailureKind::RetryableUnavailable
        }
    };
    let admissible = matches!(
        (failure_kind, rejection_category),
        (
            audit_v5::EndpointFailureKind::TerminalRejected,
            Some(
                audit_v5::RejectionCategory::Pow
                    | audit_v5::RejectionCategory::Blocked
                    | audit_v5::RejectionCategory::Invalid
                    | audit_v5::RejectionCategory::Unsupported
                    | audit_v5::RejectionCategory::Restricted,
            ),
        ) | (audit_v5::EndpointFailureKind::NotExposed, None)
            | (
                audit_v5::EndpointFailureKind::PossiblyExposed,
                None | Some(audit_v5::RejectionCategory::Error),
            )
            | (
                audit_v5::EndpointFailureKind::RetryableUnavailable,
                None | Some(
                    audit_v5::RejectionCategory::RateLimited
                        | audit_v5::RejectionCategory::AuthRequired,
                ),
            )
    );
    admissible.then_some(audit_v5::EndpointResult {
        endpoint_ref,
        status: audit_v5::EndpointStatus::Failed,
        failure_kind: Some(failure_kind),
        rejection_category,
    })
}

#[cfg(test)]
mod tests;

//! Durable, host-driven onboarding. Discovery never authorizes publication.
//! A repair is a separate proposal and revision-checked approval; its signed
//! bytes are checkpointed before they can reach a relay.
use super::*;
use nostr::prelude::{EventBuilder, FinalizeUnsignedEvent, Kind, PublicKey, Tag, Timestamp};
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use transport_nostr::{
    DirectoryEventQuery, DirectoryRelayEventRecord, RelayEndpointPolicy, canonical_relay,
};
use transport_nostr_peeler::NostrTransportEvent;

mod analytics;
mod auto_inbox;
mod cancellation;
mod client_label;
mod generated_setup;
mod generated_setup_tasks;
mod recovery;
mod relay_edits;
mod relay_repair;
mod single_device;

/// Account setup's in-memory state: interactive onboarding and generated
/// setup. Its fields are private to this module tree. `AccountManager` holds
/// one handle for its hooks (reconcile, the teardown fence, removal and the
/// two shutdown phases) and reaches nothing else through it.
#[derive(Clone)]
pub(super) struct SetupState {
    generated_setup_local_transaction: Arc<Mutex<()>>,
    onboarding_state: Arc<StdMutex<HashMap<String, std::sync::Weak<StdMutex<()>>>>>,
    onboarding_updates: Arc<StdMutex<HashMap<String, watch::Sender<OnboardingSnapshot>>>>,
    onboarding_cancellations: Arc<StdMutex<OnboardingCancellationTasks>>,
    onboarding_retirements:
        Arc<StdMutex<HashMap<String, watch::Sender<Option<OnboardingAttempt>>>>>,
    #[cfg(test)]
    onboarding_test_holds: Arc<OnboardingTestHolds>,
    generated_setup_tasks: generated_setup_tasks::GeneratedSetupTasks,
}

pub(super) use generated_setup_tasks::GeneratedSetupFence;

pub(super) struct GeneratedTeardownFence {
    _background: GeneratedSetupFence,
    _foreground: Nip46RemovalGuard,
}

/// Account setup: interactive onboarding, its recovery and its sign-in
/// notices, reached through `MarmotAppRuntime::account_setup`.
///
/// It pairs setup's state with the account manager whose worker-lifecycle
/// surface it reaches workers through. It borrows both, so a call made through
/// it carries two pointers, as a call on `&AccountManager` carried one.
/// Setup's spawned tasks capture the owned pair and borrow it again inside.
#[derive(Clone, Copy)]
pub struct AccountSetup<'a> {
    state: &'a SetupState,
    manager: &'a AccountManager,
}

/// Setup's durable records: the onboarding checkpoint, the onboarding recovery
/// record and the setup state in `AccountHome`. The worker gate is a function
/// of these alone, so `AccountManager` checks it here without setup's state.
pub(super) struct SetupRecords<'a> {
    app: &'a MarmotApp,
}

impl SetupState {
    pub(super) fn new() -> Self {
        Self {
            generated_setup_local_transaction: Arc::new(Mutex::new(())),
            onboarding_state: Arc::new(StdMutex::new(HashMap::new())),
            onboarding_updates: Arc::new(StdMutex::new(HashMap::new())),
            onboarding_cancellations: Arc::new(StdMutex::new(OnboardingCancellationTasks {
                accepting: true,
                inflight: HashMap::new(),
                handles: Vec::new(),
                reaping: HashMap::new(),
            })),
            onboarding_retirements: Arc::new(StdMutex::new(HashMap::new())),
            #[cfg(test)]
            onboarding_test_holds: Arc::new(OnboardingTestHolds::default()),
            generated_setup_tasks: generated_setup_tasks::GeneratedSetupTasks::new(),
        }
    }

    /// Reconcile hook. The caller holds the worker transaction: this finishes
    /// pending onboarding recoveries and cancellations under it and never takes
    /// it again. It returns setup's future itself, so reconcile's future grows
    /// by no wrapper.
    pub(super) fn reconcile_locked<'a>(
        &'a self,
        manager: &'a AccountManager,
    ) -> impl Future<Output = ()> + Send + 'a {
        AccountSetup::new(self, manager).finish_pending_onboarding_cancellations()
    }

    /// Teardown fence, taken by removal and sign-out before the worker
    /// transaction and before they touch the account. Once it returns no
    /// generated setup attempt for the account is in flight, and none starts
    /// while it is held; the account's task carries on afterwards only if the
    /// account is still pending (`generated_setup_tasks`).
    pub(super) async fn fence_generated_setup(&self, account_id: &str) -> GeneratedSetupFence {
        self.generated_setup_tasks.fence(account_id).await
    }

    /// Stop background setup, then finish admitted foreground setup before
    /// sign-out withdraws its slot. Do not hold global local admission here.
    pub(super) async fn fence_generated_teardown(
        &self,
        manager: &AccountManager,
        account_id: &str,
    ) -> GeneratedTeardownFence {
        let background = self.fence_generated_setup(account_id).await;
        let transaction = manager.app.onboarding_transaction(account_id);
        let foreground = manager.lock_nip46_removal(transaction, account_id).await;
        GeneratedTeardownFence {
            _background: background,
            _foreground: foreground,
        }
    }

    /// Local deletion excludes preparation only after foreground publication
    /// has finished, so a network-bound teardown cannot block all setup.
    pub(super) async fn fence_generated_removal(
        &self,
        _teardown: &GeneratedTeardownFence,
    ) -> tokio::sync::MutexGuard<'_, ()> {
        self.generated_setup_local_transaction.lock().await
    }

    /// Direct-write hook, called under the worker transaction before an
    /// account's storage is written beside no worker (`write_without_worker`):
    /// fails, without waiting, while a worker onboarding took out of the map
    /// is still retiring. Onboarding waits for that reap under the
    /// transaction, so one is left only after its bounded wait gave up or its
    /// cancellation was dropped.
    pub(super) async fn ensure_worker_reap_settled(
        &self,
        manager: &AccountManager,
        account_id: &str,
    ) -> Result<(), AppError> {
        AccountSetup::new(self, manager)
            .await_tracked_worker_reap(account_id, Duration::ZERO)
            .await
    }

    /// Removal hook, called under the worker transaction after the removal
    /// commit point: drops the account's update channel and any stale
    /// inflight cancellation registration.
    pub(super) fn account_removed(&self, account_id: &str) {
        self.onboarding_updates
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(account_id);
        self.onboarding_cancellations
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .inflight
            .remove(account_id);
    }

    /// Shutdown's first phase, before the invite catch-up drain and the worker
    /// transaction: clears the update channels, stops accepting cancellations,
    /// joins the cancellation tasks, then aborts and joins generated setup.
    pub(super) async fn shutdown_first_phase(&self) {
        self.onboarding_updates
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
        let onboarding_cancellation_tasks = {
            let mut tasks = self
                .onboarding_cancellations
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            tasks.accepting = false;
            std::mem::take(&mut tasks.handles)
        };
        for task in onboarding_cancellation_tasks {
            let _ = task.await;
        }
        self.generated_setup_tasks.shutdown().await;
    }

    /// Whether a teardown holds `account_id`'s generated setup fence.
    #[cfg(test)]
    pub(super) fn generated_setup_fenced_for_test(&self, account_id: &str) -> bool {
        self.generated_setup_tasks.fenced_for_test(account_id)
    }

    /// Wait for every generated setup task to end on its own.
    #[cfg(test)]
    pub(super) async fn join_generated_setup_tasks_for_test(&self) {
        self.generated_setup_tasks.join_for_test().await;
    }

    /// Shutdown's second phase, under the worker transaction after the first
    /// reaper drain: joins the worker reaps setup registered since the first
    /// phase. They never take the worker transaction.
    pub(super) async fn shutdown_second_phase(&self) {
        let onboarding_reapers = {
            let mut tasks = self
                .onboarding_cancellations
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            std::mem::take(&mut tasks.handles)
        };
        for task in onboarding_reapers {
            let _ = task.await;
        }
    }
}

impl<'a> AccountSetup<'a> {
    pub(super) fn new(state: &'a SetupState, manager: &'a AccountManager) -> Self {
        Self { state, manager }
    }

    fn app(&self) -> &'a MarmotApp {
        &self.manager.app
    }

    fn shared(&self) -> &'a RuntimeSharedServices {
        &self.manager.shared
    }

    fn records(&self) -> SetupRecords<'a> {
        SetupRecords::new(self.app())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OnboardingCancelOutcome {
    Succeeded,
    TimedOut,
    Failed,
}

/// Numeric revisions are ordered only within an epoch. Recovery creates a
/// random epoch, so unknown/exhausted historical counters never get reused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct OnboardingAttempt {
    revision: u64,
    epoch: Option<[u8; 32]>,
}

struct LockedOnboardingAttempt {
    account_id: String,
    attempt: OnboardingAttempt,
    _transaction: tokio::sync::OwnedMutexGuard<()>,
}

struct OnboardingCancellationInflight {
    attempt: OnboardingAttempt,
    outcome: watch::Sender<Option<OnboardingCancelOutcome>>,
}

struct OnboardingCancellationTasks {
    accepting: bool,
    inflight: HashMap<String, OnboardingCancellationInflight>,
    handles: Vec<JoinHandle<()>>,
    reaping: HashMap<String, watch::Sender<bool>>,
}

#[cfg(test)]
pub(crate) struct OnboardingTestHold {
    pub entered: Notify,
    pub release: Notify,
}

#[cfg(test)]
impl OnboardingTestHold {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            entered: Notify::new(),
            release: Notify::new(),
        })
    }

    pub async fn wait_until_entered(&self) {
        timeout(Duration::from_secs(2), self.entered.notified())
            .await
            .expect("onboarding operation did not enter the test hold");
    }
}

#[cfg(test)]
#[derive(Default)]
struct OnboardingTestHolds {
    pub activation: StdMutex<Option<Arc<OnboardingTestHold>>>,
    pub publication: StdMutex<Option<Arc<OnboardingTestHold>>>,
    pub setup_cleanup: StdMutex<Option<Arc<OnboardingTestHold>>>,
    pub worker_reap: StdMutex<Option<Arc<OnboardingTestHold>>>,
    pub cancellation_recovery: StdMutex<Option<Arc<OnboardingTestHold>>>,
    pub auto_inbox_send: StdMutex<Option<Arc<OnboardingTestHold>>>,
}

#[derive(Clone, Copy)]
enum OnboardingPersist {
    Update,
    CreateAttempt,
}

// v3 forbids older v2 cancellation/restart semantics. Recovered attempts use
// v4 because a v3 reader cannot enforce epoch-scoped approvals. v5 protects
// append semantics from v3/v4 readers, with or without a recovery epoch.
// v6 fences typed lossless relay previews from v3/v4/v5 readers that would
// silently discard the preview and publish a destructive replacement.
const ONBOARDING_VERSION: u32 = 3;
const RECOVERED_ONBOARDING_VERSION: u32 = 4;
const APPEND_ONBOARDING_VERSION: u32 = 5;
const LOSSLESS_RELAY_REPAIR_ONBOARDING_VERSION: u32 = 6;
// Earlier readers recompute all typed previews as automatic repairs.
const MANUAL_RELAY_EDIT_ONBOARDING_VERSION: u32 = 7;
// Earlier readers ignore in-flight automatic missing-inbox creation state.
const AUTO_INBOX_ONBOARDING_VERSION: u32 = 8;
const ONBOARDING_V2: u32 = 2;
const STEP_COUNT: usize = 6;
const MAX_RELAYS: usize = 16;
const CHECK_WAIT: Duration = Duration::from_secs(15);
const TRANSIENT_RETRY_DELAY: Duration = Duration::from_millis(500);
// A relay inspection must end on its own terms (EOSE, CLOSED, its timeout)
// before this per-relay budget cuts it off as `TimedOut`.
const _: () = assert!(
    CHECK_WAIT.as_millis() > transport_nostr::DIRECTORY_INSPECTION_WAIT.as_millis(),
    "CHECK_WAIT must outlast one relay inspection"
);
const ONBOARDING_CANCELLATION_WAIT: Duration = Duration::from_secs(15);
const CHECK_MAX_AGE: u64 = 300;
const REPAIR_SIGN_WAIT: Duration = Duration::from_secs(60);
const FUTURE_CLOCK_SKEW: u64 = 300;
const DISCOVERY_PAGE_LIMIT: usize = 32;
const MAX_FOLLOWS: usize = 10_000;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum OnboardingStep {
    Profile,
    Follows,
    Relays,
    InboxRelays,
    SingleDevice,
    KeyPackage,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum OnboardingStatus {
    Pending,
    Checking,
    Passed,
    NeedsInput,
    RetryableFailure,
    WaitingForSigner,
    Skipped,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum OnboardingIssue {
    Missing,
    Malformed,
    FutureDated,
    InvalidRelay,
    RetiredRelay,
    UnsafeRelay,
    Unreachable,
    TimedOut,
    AuthenticationRequired,
    PaymentRequired,
    AccessRestricted,
    NoUsableRoute,
    PublicationFailed,
    SignerUnavailable,
    SignerRejected,
    RecordChanged,
    Interrupted,
    TooManyRelays,
    // Retained for checkpoint and binding compatibility; current notices omit it.
    MultiDeviceUnsupported,
    OtherInstallationPossible,
    DiscoveryIncomplete,
    /// A bounded declared-route query completed; not publication evidence.
    InspectionCompleted,
    /// A relay answered with a `rate-limited:` refusal.
    RateLimited,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum OnboardingAction {
    Retry,
    ContinueWithout,
    UseRecommendedRelays,
    EditRelays,
    EditProfile,
    EditFollows,
    ApproveRepair,
    CancelRepair,
    ReconnectSigner,
    EditDiscoveryRelays,
    ContinueAnyway,
    CancelOnboarding,
    /// Preview removing declared relays the check showed cannot serve their
    /// role, through `propose_onboarding_relay_repair`. Offered only when that
    /// preview would be approvable and remove at least one entry. Advice only:
    /// readiness never depends on it, and declining it costs nothing.
    RemoveUnusableRelays,
}
/// Evidence from the queried relays, never a claim that multi-device use is safe.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum OnboardingDeviceDiscovery {
    NoneFound,
    OtherInstallationPossible,
    Unknown,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct OnboardingDevicePackage {
    pub slot_id: String,
    pub key_package_ref_hex: Option<String>,
    pub event_id_hex: String,
    /// Original event timestamp, not a last-active timestamp.
    pub published_at: u64,
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub usable: bool,
    /// The app name the record's publisher put in its first `client` tag, for
    /// wording such as "messaging keys from <client>". Peer-controlled: render
    /// it as untrusted plain text, and never use it for trust, identity or
    /// security decisions, since any signer can claim any name. MDK removes
    /// control, bidirectional and invisible formatting characters, collapses
    /// whitespace, keeps at most 64 whole grapheme clusters and 1024 bytes, and
    /// never includes the tag's handler address. `None` when the record has no displayable label. Keep it out of
    /// logs, telemetry and analytics.
    #[serde(default)]
    pub client: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct OnboardingSingleDeviceNotice {
    pub discovery: OnboardingDeviceDiscovery,
    pub other_packages: Vec<OnboardingDevicePackage>,
    pub discovery_complete: bool,
    pub acknowledged_at: Option<u64>,
}
/// The operation that produced an observation. Independent operations retain
/// separate findings even when they concern the same endpoint.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum OnboardingFindingContext {
    /// No relay-operation provenance, including historical checkpoints and
    /// notices outside relay diagnostics.
    #[default]
    Unknown,
    RecordDiscovery,
    PublishedDeclaration,
    DeclaredRoute,
    RepairApproval,
    RepairPublication,
}
/// What was actually checked, independently of a relay's declared role.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum OnboardingCheckPurpose {
    #[default]
    Unknown,
    RecordLookup,
    DeclarationValidation,
    DirectoryQuery,
    SourceFreshness,
    EventPublication,
}
/// Evidence for the checked purpose, not a permanent relay-health verdict.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum OnboardingCheckOutcome {
    #[default]
    Unknown,
    Success,
    Failure,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct OnboardingFinding {
    pub issue: OnboardingIssue,
    pub endpoint: Option<String>,
    #[serde(default)]
    pub context: OnboardingFindingContext,
    #[serde(default)]
    pub purpose: OnboardingCheckPurpose,
    #[serde(default)]
    pub outcome: OnboardingCheckOutcome,
    /// Signed role, never evidence that publication will be accepted.
    #[serde(default)]
    pub declared_capability: OnboardingRelayCapability,
    /// Applicable current step actions. Empty means no finding-specific action;
    /// these never bypass proposal approval or authorize endpoint removal.
    #[serde(default)]
    pub actions: Vec<OnboardingAction>,
    /// First snapshot exposing this observation, scoped by account/recovery
    /// epoch. Retention/resume never refreshes it; use the step's checked_at for
    /// observation time. It is not a live-health certificate.
    #[serde(default)]
    pub observed_revision: Option<u64>,
    /// The inspection held the account's own local key, so the client
    /// answered any NIP-42 challenge itself. An authentication or payment
    /// refusal is then the relay's policy for this account, not a signer
    /// fault. A host or remote signer that is slow or offline looks the same
    /// as a refusal, so its refusals never set this.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    local_key_held: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct OnboardingStepState {
    pub step: OnboardingStep,
    pub status: OnboardingStatus,
    pub findings: Vec<OnboardingFinding>,
    pub actions: Vec<OnboardingAction>,
    pub checked_at: Option<u64>,
}
/// How a relay entry's original NIP-65 marker or inbox tag is interpreted.
/// `Other` covers unrelated tags and malformed/future relay markers; callers
/// must keep `fields` rather than reconstructing an event from this enum.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum OnboardingRelayTagRole {
    Other,
    Unmarked,
    Read,
    Write,
    Inbox,
}

/// A single tag in its exact event order, including duplicate and non-relay tags.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct OnboardingRelayTag {
    pub fields: Vec<String>,
    pub endpoint: Option<String>,
    pub role: OnboardingRelayTagRole,
}

/// Whether a consent-gated minimal proposal changes an exact tag occurrence.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum OnboardingRelayTagDisposition {
    Retained,
    Removed,
    Added,
}

/// The missing route capability supplied by an added tag.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum OnboardingRelayCapability {
    #[default]
    None,
    Read,
    Write,
    ReadAndWrite,
    Inbox,
}

/// Why a relay repair removes a declared entry: what the check observed, by
/// class, for hosts to explain. `None` on retained and added entries.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum OnboardingRelayRemovalReason {
    #[default]
    None,
    /// The host is on MDK's retired-relay denylist.
    Retired,
    /// The relay refused the declared-route check with `auth-required`
    /// although the client could authenticate as the account (NIP-42).
    AuthenticationRequired,
    /// The relay refused the declared-route check with `payment-required`
    /// while the client could authenticate as the account.
    PaymentRequired,
}

/// One exact before/after tag occurrence and its effect on route capability.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct OnboardingRelayTagChange {
    pub disposition: OnboardingRelayTagDisposition,
    pub before_index: Option<u64>,
    pub after_index: Option<u64>,
    pub fields: Vec<String>,
    pub endpoint: Option<String>,
    pub role: OnboardingRelayTagRole,
    pub restores: OnboardingRelayCapability,
    /// Set on every `Removed` change.
    #[serde(default)]
    pub removal_reason: OnboardingRelayRemovalReason,
}

/// A lossless, non-publishing preview. `ManualReview` is intentionally not
/// approvable; hosts may prefill an editor from `before_tags` but cannot sign
/// an empty or guessed replacement through this preview.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum OnboardingRelayRepairMode {
    ManualReview,
    RemovalOnly,
    Additive,
    RemovalAndAdditive,
}

/// Exact signed-declaration source and proposed replacement for user review.
/// Both tag arrays include unrelated fields in order; content is never edited.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct OnboardingRelayRepair {
    pub mode: OnboardingRelayRepairMode,
    pub original_event_id: Option<String>,
    pub original_content: String,
    pub proposed_content: String,
    pub before_tags: Vec<OnboardingRelayTag>,
    pub after_tags: Vec<OnboardingRelayTag>,
    pub changes: Vec<OnboardingRelayTagChange>,
}

/// The relay declarations that approval will publish. Unknown non-relay tags
/// and the original event content are retained internally.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct OnboardingRepairProposal {
    pub step: OnboardingStep,
    pub revision: u64,
    pub previous_event_id: Option<String>,
    pub read_relays: Vec<String>,
    pub write_relays: Vec<String>,
    pub profile: Option<UserProfileMetadata>,
    pub follows: Option<Vec<String>>,
    #[serde(default)]
    pub relay_repair: Option<OnboardingRelayRepair>,
    /// The check this proposal was built on was inconclusive: a record lookup
    /// source failed, or no declared route answered. A newer record may sit on
    /// a source that did not answer, and the declared relays may work for
    /// other clients. Hosts confirm at the user's own risk before approving.
    #[serde(default)]
    pub inconclusive: bool,
    /// The declared routes this relay-repair preview treats as unusable,
    /// keyed by normalized endpoint: the check's evidence, kept with the
    /// proposal so approval and publication rebuild the same preview after
    /// the step's findings are replaced.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    unusable_routes: BTreeMap<String, OnboardingRelayRemovalReason>,
}
/// Kind-10050 inbox relay list created automatically during onboarding after
/// complete discovery confirmed none existed.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct OnboardingCreatedInboxList {
    pub relays: Vec<String>,
    pub event_id: String,
    pub published_at: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct OnboardingSnapshot {
    pub account_id_hex: String,
    /// Present after explicit recovery. Approvals and device acknowledgments
    /// must use the epoch-aware APIs with this value and the displayed revision.
    #[serde(default)]
    pub recovery_epoch: Option<String>,
    pub revision: u64,
    pub ready: bool,
    pub steps: Vec<OnboardingStepState>,
    pub proposal: Option<OnboardingRepairProposal>,
    #[serde(default)]
    pub single_device_notice: Option<OnboardingSingleDeviceNotice>,
    #[serde(default)]
    pub created_inbox_list: Option<OnboardingCreatedInboxList>,
    #[serde(default)]
    pub cancellation_pending: bool,
}
/// Hosts pass the same default relay sets used by account creation. Discovery
/// relays are independent indexers. They are not advertised as account relays;
/// generated-account setup may send public relay lists and profile metadata
/// to them for discovery.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct OnboardingOptions {
    pub default_relays: Vec<String>,
    pub discovery_relays: Vec<String>,
    /// Recommended relays for the kind-10050 inbox list. Empty uses
    /// `default_relays`, which otherwise serve both relay-list steps.
    #[serde(default)]
    pub inbox_relays: Vec<String>,
    /// Automatically publish a kind-10050 inbox list using the recommended
    /// default relay when complete discovery confirms none exists.
    #[serde(default)]
    pub create_missing_inbox_list: bool,
    /// Automatically pass the `SingleDevice` step when complete discovery finds
    /// no other installation (`OnboardingDeviceDiscovery::NoneFound`), while
    /// keeping `single_device_notice` in the snapshot for display.
    #[serde(default)]
    pub pass_device_notice_when_none_found: bool,
    /// Omit the deployment's public indexers from saved discovery relays for
    /// lookups and repairs, falling back to `default_relays` if none remain.
    /// Account declarations and explicit [`AccountSetup::set_onboarding_discovery_relays`]
    /// choices still apply. Creating an inbox list requires approval. Only
    /// [`crate::MarmotApp::set_account_selected_relays_only`] lifts the restriction.
    #[serde(skip)]
    pub selected_relays_only: bool,
}
impl OnboardingOptions {
    /// The recommended relays for a relay-list step.
    fn defaults_for(&self, step: OnboardingStep) -> &[String] {
        if step == OnboardingStep::InboxRelays && !self.inbox_relays.is_empty() {
            &self.inbox_relays
        } else {
            &self.default_relays
        }
    }
}
#[derive(Clone, Serialize, Deserialize)]
struct OnboardingCheckpoint {
    version: u32,
    snapshot: OnboardingSnapshot,
    options: OnboardingOptions,
    records: Vec<Option<NostrTransportEvent>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    inbox_auth_probe: Option<InboxAuthProbe>,
    // Persisted before signing/publication. Approval survives cancellation;
    // a retry republishes precisely the same event once signed.
    approved: bool,
    signed_repair: Option<NostrTransportEvent>,
    // Whether any publish attempt of `signed_repair` may have reached a relay.
    // `Some(false)` means every attempt's targets definitively rejected or
    // never sent the event, unlocking `CancelRepair` / `EditRelays`. `None`
    // (old checkpoints, or mid-attempt) and `Some(true)` stay conservative.
    #[serde(default)]
    repair_may_have_published: Option<bool>,
    /// Relay endpoints that already acknowledged `signed_repair`. Persisted
    /// before local directory ingestion so a post-ACK ingestion error or crash
    /// resumes local completion without re-publishing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    repair_accepted_endpoints: Option<Vec<String>>,
    /// In-flight automatic creation of a missing kind-10050 inbox list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    auto_inbox: Option<auto_inbox::PendingAutoInbox>,
    /// True once any verified signed kind-10050 (including future-dated) has
    /// been observed during this attempt; prevents later empty retries from
    /// overwriting it automatically.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    seen_signed_inbox_list: bool,
    /// True after the user rejects signing an automatic kind-10050 in this
    /// attempt; falls back to manual selection instead of re-prompting.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    auto_inbox_declined: bool,
    #[serde(default)]
    append_relays: bool,
    #[serde(default)]
    manual_relay_edit: bool,
    #[serde(default)]
    single_device_acknowledged: bool,
    // The acknowledged device notice a staleness recheck reset (mdk#3442). Its rerun
    // discovery restores the acknowledgment only when it shows nothing new.
    // Older readers ignore it and ask again.
    #[serde(default)]
    stale_device_acknowledgment: Option<AcknowledgedDeviceNotice>,
    #[serde(default)]
    setup_cleanup_pending: bool,
    #[serde(default)]
    attempt_start_revision: u64,
    // A host-selected discovery set is used as given, without public indexers,
    // so a host can still look past an unreachable indexer.
    #[serde(default)]
    explicit_discovery: bool,
    // The pauses this attempt has counted in usage diagnostics (mdk#3440).
    #[serde(default)]
    reported_pauses: Vec<analytics::OnboardingPauseKey>,
    #[serde(skip)]
    relay_answers: RelayAnswers,
}

/// What relays answered during the current host call. Never saved: cancel,
/// restart and Retry start without it (mdk#4836).
#[derive(Clone, Default)]
struct RelayAnswers {
    /// When the first of these answers was asked for.
    since: u64,
    /// The relays asked for the account's relay list, and what they answered.
    relay_list: Option<(Vec<String>, OnboardingInspection)>,
    /// Relays that did not answer while another one did, by canonical URL.
    unanswered: HashMap<String, OnboardingFinding>,
    /// Relays that accepted a repair, by canonical URL. They hold the new
    /// record, so the next checks ask them even if a lookup on them failed.
    accepted_write: HashSet<String>,
}

impl RelayAnswers {
    fn drop_expired(&mut self) {
        let now = unix_now_seconds();
        if now.abs_diff(self.since) > CHECK_MAX_AGE {
            *self = Self {
                since: now,
                ..Self::default()
            };
        }
    }

    /// The kept lookup, if it asked exactly `sources`.
    fn relay_list_from(&self, sources: &[String]) -> Option<&OnboardingInspection> {
        self.relay_list
            .as_ref()
            .filter(|(asked, _)| asked == sources)
            .map(|(_, inspection)| inspection)
    }

    fn note_unanswered(&mut self, inspection: &OnboardingInspection) {
        // When no relay answered, our own connection may be down.
        if inspection.completed.is_empty() {
            return;
        }
        for failure in &inspection.failures {
            if let Some(endpoint) = &failure.endpoint
                && is_transport_failure(failure.issue)
                && !inspection
                    .record_endpoints
                    .values()
                    .any(|sources| sources.contains(endpoint))
            {
                self.unanswered
                    .insert(canonical_relay(endpoint), failure.clone());
            }
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct InboxAuthProbe {
    declaration: InboxAuthDeclaration,
    endpoint: String,
    try_next: bool,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct InboxAuthDeclaration {
    created_at: u64,
    routes_hash: [u8; 32],
}

impl InboxAuthDeclaration {
    fn new(created_at: u64, endpoints: &[String]) -> Self {
        use sha2::{Digest, Sha256};

        // The cache keeps no event ID. Use the same identity for an effective
        // inbox list whether it came from a relay or the directory cache.
        let routes: BTreeSet<_> = endpoints
            .iter()
            .map(|endpoint| canonical_relay(endpoint))
            .collect();
        let mut digest = Sha256::new();
        for route in routes {
            digest.update((route.len() as u64).to_be_bytes());
            digest.update(route.as_bytes());
        }
        Self {
            created_at,
            routes_hash: digest.finalize().into(),
        }
    }
}

/// A device notice the user acknowledged, with the findings shown beside it.
#[derive(Clone, Serialize, Deserialize)]
struct AcknowledgedDeviceNotice {
    notice: OnboardingSingleDeviceNotice,
    findings: Vec<OnboardingFinding>,
}
impl AcknowledgedDeviceNotice {
    /// Whether fresh discovery shows nothing the user has not acknowledged:
    /// no other slot, no slot newly carrying a usable package, no new
    /// finding, and no less complete a result.
    fn covers(
        &self,
        notice: &OnboardingSingleDeviceNotice,
        findings: &[OnboardingFinding],
    ) -> bool {
        (notice.discovery_complete || !self.notice.discovery_complete)
            && notice.other_packages.iter().all(|fresh| {
                self.notice
                    .other_packages
                    .iter()
                    .any(|seen| seen.slot_id == fresh.slot_id && (seen.usable || !fresh.usable))
            })
            && findings.iter().all(|fresh| {
                self.findings
                    .iter()
                    .any(|seen| seen.issue == fresh.issue && seen.endpoint == fresh.endpoint)
            })
    }
}

pub struct OnboardingSubscription {
    pub snapshot: OnboardingSnapshot,
    receiver: watch::Receiver<OnboardingSnapshot>,
}
impl OnboardingSubscription {
    pub async fn recv(&mut self) -> Option<OnboardingSnapshot> {
        self.receiver.changed().await.ok()?;
        Some(self.receiver.borrow_and_update().clone())
    }
}
impl OnboardingStep {
    fn index(self) -> usize {
        match self {
            Self::Profile => 0,
            Self::Follows => 1,
            Self::Relays => 2,
            Self::InboxRelays => 3,
            Self::SingleDevice => 4,
            Self::KeyPackage => 5,
        }
    }
    fn kind(self) -> u64 {
        match self {
            Self::Profile => 0,
            Self::Follows => 3,
            Self::Relays => 10002,
            Self::InboxRelays => 10050,
            Self::KeyPackage | Self::SingleDevice => 30443,
        }
    }
    fn optional(self) -> bool {
        matches!(self, Self::Profile | Self::Follows)
    }
    fn relay(self) -> bool {
        matches!(self, Self::Relays | Self::InboxRelays)
    }
}
impl OnboardingCheckpoint {
    fn reset_step(&mut self, step: OnboardingStep) {
        if step.optional() && self.snapshot.steps[step.index()].status == OnboardingStatus::Skipped
        {
            return;
        }
        if step == OnboardingStep::SingleDevice {
            self.single_device_acknowledged = false;
            self.stale_device_acknowledgment = None;
            self.snapshot.single_device_notice = None;
        }
        self.set(step, OnboardingStatus::Pending, Vec::new());
    }
    fn new(account: &AccountSummary, options: OnboardingOptions) -> Self {
        let steps = [
            OnboardingStep::Profile,
            OnboardingStep::Follows,
            OnboardingStep::Relays,
            OnboardingStep::InboxRelays,
            OnboardingStep::SingleDevice,
            OnboardingStep::KeyPackage,
        ]
        .into_iter()
        .map(|step| OnboardingStepState {
            step,
            status: OnboardingStatus::Pending,
            findings: Vec::new(),
            actions: Vec::new(),
            checked_at: None,
        })
        .collect();
        Self {
            version: ONBOARDING_VERSION,
            snapshot: OnboardingSnapshot {
                account_id_hex: account.account_id_hex.clone(),
                recovery_epoch: None,
                revision: 0,
                ready: false,
                steps,
                proposal: None,
                single_device_notice: None,
                created_inbox_list: None,
                cancellation_pending: false,
            },
            options,
            records: vec![None; STEP_COUNT],
            inbox_auth_probe: None,
            approved: false,
            signed_repair: None,
            repair_may_have_published: None,
            repair_accepted_endpoints: None,
            auto_inbox: None,
            seen_signed_inbox_list: false,
            auto_inbox_declined: false,
            append_relays: false,
            manual_relay_edit: false,
            single_device_acknowledged: false,
            stale_device_acknowledgment: None,
            setup_cleanup_pending: false,
            attempt_start_revision: 0,
            explicit_discovery: false,
            reported_pauses: Vec::new(),
            relay_answers: RelayAnswers::default(),
        }
    }
    fn new_attempt(
        account: &AccountSummary,
        options: OnboardingOptions,
        attempt_start_revision: u64,
        high_water: u64,
    ) -> Self {
        let mut checkpoint = Self::new(account, options);
        checkpoint.attempt_start_revision = attempt_start_revision;
        checkpoint.snapshot.revision = high_water;
        checkpoint
    }
    fn high_water(&self) -> u64 {
        self.snapshot.revision.max(self.attempt_start_revision)
    }
    fn defaults_need_edit(&self) -> bool {
        let Some(event) = &self.records[OnboardingStep::Relays.index()] else {
            return false;
        };
        let inherited = raw_relay_keys(event);
        let writes: HashSet<_> = crate::relay_list_state_from_event(event)
            .into_iter()
            .flat_map(|state| state.write_relays)
            .map(|relay| canonical_relay(&relay))
            .collect();
        self.options.default_relays.iter().all(|relay| {
            let key = canonical_relay(relay);
            inherited.contains(&key) && !writes.contains(&key)
        })
    }
    /// A relay step whose check could not conclude in a way the user can fix
    /// by editing the list: no declared route answered, or the lookup found no
    /// record while a source that vouches for the account's records answered
    /// and another failed (`DiscoveryIncomplete`). Once a declaration's routes
    /// were probed (including a cached declaration whose routes were checked),
    /// the declared-route outcome alone decides editability. An interruption
    /// is not evidence either way.
    fn relay_check_failed_editably(
        &self,
        step: OnboardingStep,
        status: OnboardingStatus,
        findings: &[OnboardingFinding],
    ) -> bool {
        step.relay()
            && status == OnboardingStatus::RetryableFailure
            && !findings
                .iter()
                .any(|finding| finding.issue == OnboardingIssue::Interrupted)
            && findings.iter().any(|finding| {
                (finding.context == OnboardingFindingContext::DeclaredRoute
                    && finding.issue == OnboardingIssue::NoUsableRoute)
                    || (finding.context == OnboardingFindingContext::RecordDiscovery
                        && finding.issue == OnboardingIssue::DiscoveryIncomplete
                        && self.records[step.index()].is_none()
                        && !findings
                            .iter()
                            .any(|f| f.context == OnboardingFindingContext::DeclaredRoute))
                    || (finding.context == OnboardingFindingContext::RepairPublication
                        && finding.issue == OnboardingIssue::PublicationFailed)
            })
    }
    /// Whether initial KeyPackage publication failed on declared write relays,
    /// so the user can edit their NIP-65 list (`Relays`) to choose writable
    /// relays without rewinding `Relays` (mdk#3747).
    fn key_package_write_relays_editable(&self) -> bool {
        let relays = &self.snapshot.steps[OnboardingStep::Relays.index()];
        let kp = &self.snapshot.steps[OnboardingStep::KeyPackage.index()];
        relays.status == OnboardingStatus::Passed
            && kp.status == OnboardingStatus::RetryableFailure
            && kp
                .findings
                .iter()
                .any(|finding| finding.issue == OnboardingIssue::PublicationFailed)
            && kp.findings.iter().any(|finding| finding.endpoint.is_some())
    }
    /// Whether appending the recommended defaults can change this step's list.
    fn recommended_relays_apply(&self, step: OnboardingStep, status: OnboardingStatus) -> bool {
        // Appending cannot change an inherited role to create an outbox.
        if step == OnboardingStep::Relays && self.defaults_need_edit() {
            return false;
        }
        // After a failed check, appending only defaults the list already
        // declares cannot add the route that failed.
        status == OnboardingStatus::NeedsInput
            || self.records[step.index()].as_ref().is_none_or(|event| {
                let inherited = raw_relay_keys(event);
                self.options
                    .defaults_for(step)
                    .iter()
                    .any(|relay| !inherited.contains(&canonical_relay(relay)))
            })
    }
    /// A relay step the user may edit now, with or without defaults.
    fn relay_step_editable(&self, step: OnboardingStep) -> bool {
        let state = &self.snapshot.steps[step.index()];
        step.relay()
            && (state.status == OnboardingStatus::NeedsInput
                || self.relay_check_failed_editably(step, state.status, &state.findings)
                || (step == OnboardingStep::Relays && self.key_package_write_relays_editable()))
    }
    fn attempt(&self) -> OnboardingAttempt {
        use sha2::{Digest, Sha256};
        OnboardingAttempt {
            revision: self.attempt_start_revision,
            epoch: self
                .snapshot
                .recovery_epoch
                .as_ref()
                .map(|epoch| Sha256::digest(epoch.as_bytes()).into()),
        }
    }

    fn discard_unsent_auto_inbox(&mut self) {
        if self
            .auto_inbox
            .as_ref()
            .is_some_and(|pending| !pending.send_started())
        {
            self.auto_inbox = None;
            self.set(
                OnboardingStep::InboxRelays,
                OnboardingStatus::Checking,
                Vec::new(),
            );
        }
    }

    fn set(
        &mut self,
        step: OnboardingStep,
        status: OnboardingStatus,
        mut findings: Vec<OnboardingFinding>,
    ) {
        let actions = match status {
            OnboardingStatus::NeedsInput if step == OnboardingStep::SingleDevice => vec![
                OnboardingAction::ContinueAnyway,
                OnboardingAction::CancelOnboarding,
                OnboardingAction::Retry,
                OnboardingAction::EditDiscoveryRelays,
            ],
            OnboardingStatus::NeedsInput | OnboardingStatus::RetryableFailure => {
                let mut actions = vec![
                    OnboardingAction::Retry,
                    OnboardingAction::EditDiscoveryRelays,
                ];
                if step.optional() {
                    actions.push(OnboardingAction::ContinueWithout);
                    if status == OnboardingStatus::NeedsInput {
                        actions.push(if step == OnboardingStep::Profile {
                            OnboardingAction::EditProfile
                        } else {
                            OnboardingAction::EditFollows
                        });
                    }
                }
                // Inconclusive discovery never proposes a replacement by
                // itself; the user may still edit after one (see below).
                if step.relay()
                    && (status == OnboardingStatus::NeedsInput
                        || self.relay_check_failed_editably(step, status, &findings))
                {
                    if self.recommended_relays_apply(step, status) {
                        actions.push(OnboardingAction::UseRecommendedRelays);
                    }
                    actions.push(OnboardingAction::EditRelays);
                }
                actions
            }
            OnboardingStatus::WaitingForSigner => {
                vec![OnboardingAction::ReconnectSigner, OnboardingAction::Retry]
            }
            OnboardingStatus::Passed | OnboardingStatus::Skipped => vec![OnboardingAction::Retry],
            _ => Vec::new(),
        };
        // Updating consent/actions must not make retained evidence look new.
        let retained =
            !findings.is_empty() && findings == self.snapshot.steps[step.index()].findings;
        let checked_at = if retained {
            self.snapshot.steps[step.index()].checked_at
        } else if matches!(
            status,
            OnboardingStatus::Pending | OnboardingStatus::Checking
        ) {
            None
        } else {
            Some(unix_now_seconds())
        };
        if !retained {
            for finding in &mut findings {
                if finding.observed_revision.is_none() {
                    finding.observed_revision = self.snapshot.revision.checked_add(1);
                }
            }
        }
        self.snapshot.steps[step.index()] = OnboardingStepState {
            step,
            status,
            findings,
            actions,
            checked_at,
        };
        self.snapshot.ready = self.snapshot.steps.iter().all(|s| {
            matches!(
                s.status,
                OnboardingStatus::Passed | OnboardingStatus::Skipped
            )
        });
    }

    fn sync_finished_step_retry_actions(&mut self) {
        if self.snapshot.cancellation_pending {
            return;
        }
        let sending_auto_inbox = self
            .auto_inbox
            .as_ref()
            .is_some_and(auto_inbox::PendingAutoInbox::send_started);
        for step in &mut self.snapshot.steps {
            if sending_auto_inbox && step.step != OnboardingStep::InboxRelays {
                step.actions
                    .retain(|action| *action != OnboardingAction::Retry);
            } else if matches!(
                step.status,
                OnboardingStatus::Passed | OnboardingStatus::Skipped
            ) && !step.actions.contains(&OnboardingAction::Retry)
            {
                step.actions.insert(0, OnboardingAction::Retry);
            }
        }
    }
}
fn finding(issue: OnboardingIssue) -> OnboardingFinding {
    OnboardingFinding {
        issue,
        endpoint: None,
        context: OnboardingFindingContext::Unknown,
        purpose: OnboardingCheckPurpose::Unknown,
        outcome: OnboardingCheckOutcome::Unknown,
        declared_capability: OnboardingRelayCapability::None,
        actions: Vec::new(),
        observed_revision: None,
        local_key_held: false,
    }
}

fn missing_record_finding() -> OnboardingFinding {
    finding(OnboardingIssue::Missing).in_context(
        OnboardingFindingContext::RecordDiscovery,
        OnboardingCheckPurpose::RecordLookup,
    )
}

impl OnboardingFinding {
    fn at_repair_approval(self) -> Self {
        self.in_context(
            OnboardingFindingContext::RepairApproval,
            OnboardingCheckPurpose::SourceFreshness,
        )
    }

    fn in_context(
        mut self,
        context: OnboardingFindingContext,
        purpose: OnboardingCheckPurpose,
    ) -> Self {
        self.context = context;
        self.purpose = purpose;
        self.outcome = match self.issue {
            OnboardingIssue::InspectionCompleted => OnboardingCheckOutcome::Success,
            OnboardingIssue::TimedOut
            | OnboardingIssue::Unreachable
            | OnboardingIssue::RateLimited
            | OnboardingIssue::Interrupted
            | OnboardingIssue::DiscoveryIncomplete
            | OnboardingIssue::TooManyRelays
            | OnboardingIssue::SignerUnavailable
            | OnboardingIssue::SignerRejected
            | OnboardingIssue::PublicationFailed => OnboardingCheckOutcome::Unknown,
            _ => OnboardingCheckOutcome::Failure,
        };
        self
    }
}

fn declared_capabilities(
    event: &NostrTransportEvent,
    step: OnboardingStep,
) -> HashMap<String, OnboardingRelayCapability> {
    use OnboardingRelayCapability::*;
    let name = if step == OnboardingStep::InboxRelays {
        "relay"
    } else {
        "r"
    };
    let mut capabilities = HashMap::new();
    for tag in &event.tags {
        if !tag.first().is_some_and(|field| field == name) {
            continue;
        }
        let Some(endpoint) = tag.get(1) else {
            continue;
        };
        let capability = if step == OnboardingStep::InboxRelays {
            Inbox
        } else {
            match tag.get(2).map(String::as_str) {
                std::option::Option::None => ReadAndWrite,
                Some(marker) if marker.eq_ignore_ascii_case("read") => Read,
                Some(marker) if marker.eq_ignore_ascii_case("write") => Write,
                _ => None,
            }
        };
        let existing = capabilities
            .entry(canonical_relay(endpoint))
            .or_insert(None);
        *existing = match (*existing, capability) {
            (Read, Write) | (Write, Read) | (ReadAndWrite, _) | (_, ReadAndWrite) => ReadAndWrite,
            (None, role) => role,
            (role, _) => role,
        };
    }
    capabilities
}

fn refresh_finding_actions(snapshot: &mut OnboardingSnapshot) {
    for step in &mut snapshot.steps {
        for finding in &mut step.findings {
            finding.actions.clear();
            if finding.outcome == OnboardingCheckOutcome::Success {
                continue;
            }
            let applicable: &[OnboardingAction] = match finding.context {
                OnboardingFindingContext::Unknown
                    if finding.observed_revision.is_some()
                        && matches!(
                            finding.issue,
                            OnboardingIssue::SignerUnavailable | OnboardingIssue::SignerRejected
                        ) =>
                {
                    &[OnboardingAction::Retry, OnboardingAction::ReconnectSigner]
                }
                OnboardingFindingContext::Unknown => &[],
                OnboardingFindingContext::RecordDiscovery
                    if finding.issue == OnboardingIssue::Missing =>
                {
                    &[
                        OnboardingAction::Retry,
                        OnboardingAction::EditDiscoveryRelays,
                        OnboardingAction::EditRelays,
                        OnboardingAction::UseRecommendedRelays,
                        OnboardingAction::EditProfile,
                        OnboardingAction::EditFollows,
                        OnboardingAction::ContinueWithout,
                    ]
                }
                // An incomplete lookup the user may edit past (the step
                // offers the edit only when it applies).
                OnboardingFindingContext::RecordDiscovery
                    if finding.issue == OnboardingIssue::DiscoveryIncomplete =>
                {
                    &[
                        OnboardingAction::Retry,
                        OnboardingAction::EditDiscoveryRelays,
                        OnboardingAction::EditRelays,
                        OnboardingAction::UseRecommendedRelays,
                        OnboardingAction::ContinueWithout,
                        OnboardingAction::ReconnectSigner,
                    ]
                }
                OnboardingFindingContext::RecordDiscovery
                | OnboardingFindingContext::RepairApproval => &[
                    OnboardingAction::Retry,
                    OnboardingAction::EditDiscoveryRelays,
                    OnboardingAction::ContinueWithout,
                    OnboardingAction::ReconnectSigner,
                ],
                OnboardingFindingContext::PublishedDeclaration => &[
                    OnboardingAction::Retry,
                    OnboardingAction::EditRelays,
                    OnboardingAction::EditProfile,
                    OnboardingAction::EditFollows,
                    OnboardingAction::UseRecommendedRelays,
                    OnboardingAction::ApproveRepair,
                    OnboardingAction::CancelRepair,
                    OnboardingAction::ContinueWithout,
                ],
                // No declared route answered: the list itself may need editing.
                OnboardingFindingContext::DeclaredRoute
                    if finding.issue == OnboardingIssue::NoUsableRoute =>
                {
                    &[
                        OnboardingAction::Retry,
                        OnboardingAction::EditRelays,
                        OnboardingAction::UseRecommendedRelays,
                        OnboardingAction::ReconnectSigner,
                    ]
                }
                // Initial KeyPackage write refusals on declared outboxes:
                // offer editing write relays (`Relays`) alongside Retry.
                OnboardingFindingContext::DeclaredRoute
                    if finding.purpose == OnboardingCheckPurpose::EventPublication =>
                {
                    &[
                        OnboardingAction::Retry,
                        OnboardingAction::EditRelays,
                        OnboardingAction::ReconnectSigner,
                    ]
                }
                // A failed read query offers no finding-level edit. A policy
                // refusal of the local key reaches the step's advice instead
                // (`RemoveUnusableRelays`, mdk#3449).
                OnboardingFindingContext::DeclaredRoute => {
                    &[OnboardingAction::Retry, OnboardingAction::ReconnectSigner]
                }
                OnboardingFindingContext::RepairPublication => &[
                    OnboardingAction::Retry,
                    OnboardingAction::CancelRepair,
                    OnboardingAction::EditRelays,
                    OnboardingAction::ReconnectSigner,
                ],
            };
            finding.actions.extend(
                applicable
                    .iter()
                    .copied()
                    .filter(|action| step.actions.contains(action)),
            );
        }
    }
}

fn evaluated_onboarding_status(
    findings: &[OnboardingFinding],
    relay_status: Option<OnboardingStatus>,
) -> OnboardingStatus {
    // Endpoint health and the local inspection cap are advisory once a safe,
    // directionally complete route has answered. A malformed declaration still
    // blocks, and an internal interruption is not evidence of a usable route.
    if findings
        .iter()
        .any(|finding| finding.issue == OnboardingIssue::Malformed)
    {
        OnboardingStatus::NeedsInput
    } else if relay_status.is_some()
        && findings
            .iter()
            .any(|finding| finding.issue == OnboardingIssue::Interrupted)
    {
        OnboardingStatus::RetryableFailure
    } else if let Some(status) = relay_status {
        status
    } else if findings.is_empty() {
        OnboardingStatus::Passed
    } else {
        OnboardingStatus::NeedsInput
    }
}
/// Whether a step's last check was inconclusive: a record lookup source
/// failed, or no declared route answered. `Missing` is a completed lookup.
fn check_inconclusive(findings: &[OnboardingFinding]) -> bool {
    findings.iter().any(|finding| match finding.context {
        OnboardingFindingContext::RecordDiscovery => {
            finding.outcome != OnboardingCheckOutcome::Success
                && finding.issue != OnboardingIssue::Missing
        }
        OnboardingFindingContext::DeclaredRoute => finding.issue == OnboardingIssue::NoUsableRoute,
        _ => false,
    })
}
/// A preview saved before mdk#3449 has no removal reasons, and could remove
/// only retired relays. Fill those in from the rebuilt preview so approval
/// after an upgrade compares like with like; nothing else is filled in.
fn legacy_removal_reasons(
    stored: &OnboardingRelayRepair,
    expected: &OnboardingRelayRepair,
) -> OnboardingRelayRepair {
    let mut stored = stored.clone();
    if stored.changes.len() == expected.changes.len() {
        for (change, rebuilt) in stored.changes.iter_mut().zip(&expected.changes) {
            if change.disposition == OnboardingRelayTagDisposition::Removed
                && change.removal_reason == OnboardingRelayRemovalReason::None
                && rebuilt.removal_reason == OnboardingRelayRemovalReason::Retired
            {
                change.removal_reason = OnboardingRelayRemovalReason::Retired;
            }
        }
    }
    stored
}
fn onboarding_error() -> AppError {
    AppError::OnboardingActionUnavailable
}

fn migrate_onboarding_checkpoint(checkpoint: &mut OnboardingCheckpoint) {
    // Upgrade the pre-notice checkpoint without activating an unfinished
    // account. Completed accounts are not retroactively gated; a new sign-in
    // resets every step and requires the notice then.
    if checkpoint.version == 1
        && checkpoint.snapshot.steps.len() == 5
        && checkpoint.records.len() == 5
        && checkpoint.snapshot.steps.iter().map(|s| s.step).eq([
            OnboardingStep::Profile,
            OnboardingStep::Follows,
            OnboardingStep::Relays,
            OnboardingStep::InboxRelays,
            OnboardingStep::KeyPackage,
        ])
    {
        checkpoint.snapshot.steps.insert(
            4,
            OnboardingStepState {
                step: OnboardingStep::SingleDevice,
                status: if checkpoint.snapshot.ready {
                    OnboardingStatus::Skipped
                } else {
                    OnboardingStatus::Pending
                },
                findings: Vec::new(),
                actions: Vec::new(),
                checked_at: None,
            },
        );
        checkpoint.records.insert(4, None);
        if !checkpoint.snapshot.ready {
            checkpoint.set(
                OnboardingStep::KeyPackage,
                OnboardingStatus::Pending,
                Vec::new(),
            );
        }
        checkpoint.version = ONBOARDING_V2;
    }
    if checkpoint.version == ONBOARDING_V2 {
        checkpoint.version = ONBOARDING_VERSION;
    }
}

fn decode_onboarding_checkpoint(
    bytes: &[u8],
    account_id_hex: &str,
) -> Result<OnboardingCheckpoint, AppError> {
    let mut checkpoint: OnboardingCheckpoint =
        serde_json::from_slice(bytes).map_err(|_| onboarding_error())?;
    migrate_onboarding_checkpoint(&mut checkpoint);
    if !matches!(
        (
            checkpoint.version,
            checkpoint.snapshot.recovery_epoch.as_deref()
        ),
        (ONBOARDING_VERSION, None)
            | (RECOVERED_ONBOARDING_VERSION, Some(_))
            | (APPEND_ONBOARDING_VERSION, _)
            | (LOSSLESS_RELAY_REPAIR_ONBOARDING_VERSION, _)
            | (MANUAL_RELAY_EDIT_ONBOARDING_VERSION, _)
            | (AUTO_INBOX_ONBOARDING_VERSION, _)
    ) || checkpoint
        .snapshot
        .recovery_epoch
        .as_ref()
        .is_some_and(|epoch| epoch.len() != 64 || !epoch.bytes().all(|b| b.is_ascii_hexdigit()))
        || checkpoint.snapshot.account_id_hex != account_id_hex
        || checkpoint.snapshot.steps.len() != STEP_COUNT
        || checkpoint.records.len() != STEP_COUNT
        || (checkpoint.manual_relay_edit
            && checkpoint.version < MANUAL_RELAY_EDIT_ONBOARDING_VERSION)
        || (checkpoint.auto_inbox.is_some() && checkpoint.version < AUTO_INBOX_ONBOARDING_VERSION)
    {
        return Err(onboarding_error());
    }
    for (index, step) in checkpoint.snapshot.steps.iter().enumerate() {
        if step.step.index() != index {
            return Err(onboarding_error());
        }
    }
    if checkpoint.defaults_need_edit() {
        checkpoint.snapshot.steps[OnboardingStep::Relays.index()]
            .actions
            .retain(|action| *action != OnboardingAction::UseRecommendedRelays);
    }
    Ok(checkpoint)
}

/// Whether onboarding or explicit onboarding recovery currently defers
/// maintenance for `account_ref` (mdk#3265).
///
/// Permanent host-action holds (`AppError::OnboardingRequired` for incomplete
/// onboarding, and `AppError::OnboardingActionUnavailable` for pending
/// recovery records or corrupt/unknown-version checkpoints that require
/// explicit host recovery via `onboarding_recovery_required`) return
/// `Ok(true)` so scheduling stays quiet instead of spinning on a 15 s error
/// retry. Storage/I/O errors from `account_home` propagate as `Err` so the
/// worker keeps any already-armed deadline and retries.
pub(crate) fn try_onboarding_defers_key_package_maintenance(
    app: &MarmotApp,
    account_ref: &str,
) -> Result<bool, AppError> {
    match SetupRecords::new(app).require_onboarding_complete(account_ref) {
        Ok(()) => Ok(false),
        Err(AppError::OnboardingRequired | AppError::OnboardingActionUnavailable) => Ok(true),
        Err(error) => {
            tracing::warn!(
                target: "marmot_app::onboarding",
                method = "try_onboarding_defers_key_package_maintenance",
                error_kind = error.privacy_safe_kind(),
                "deferring key package maintenance after onboarding state error"
            );
            Err(error)
        }
    }
}

pub(crate) fn onboarding_defers_key_package_maintenance(
    app: &MarmotApp,
    account_ref: &str,
) -> bool {
    try_onboarding_defers_key_package_maintenance(app, account_ref).unwrap_or(true)
}

/// Whether durable setup and onboarding records allow background account work
/// (workers, attention reads, and block-list sync) for `account_ref`.
pub(crate) fn onboarding_worker_allowed(
    app: &MarmotApp,
    account_ref: &str,
) -> Result<bool, AppError> {
    SetupRecords::new(app).onboarding_worker_allowed(account_ref)
}

impl MarmotApp {
    fn discovery_indexer_keys(&self) -> HashSet<String> {
        self.deployment()
            .discovery_indexer_relays
            .iter()
            .map(|endpoint| canonical_relay(endpoint))
            .collect()
    }

    /// A host can include deployment indexers in the initial discovery list.
    /// Only a later explicit choice selects those relays independently.
    fn without_implicit_indexers(
        &self,
        c: &OnboardingCheckpoint,
        mut endpoints: Vec<String>,
    ) -> Vec<String> {
        if !c.explicit_discovery {
            let indexers = self.discovery_indexer_keys();
            endpoints.retain(|relay| !indexers.contains(&canonical_relay(relay)));
        }
        endpoints
    }

    /// Relays an earlier setup call saved for this account, which a resumed
    /// setup uses whatever its caller passes.
    pub(crate) fn saved_setup_relays(
        &self,
        account_ref: &str,
    ) -> Result<crate::selected_relays::SavedSetupRelays, AppError> {
        let records = SetupRecords::new(self);
        let account = records.resolve(account_ref)?;
        let mut relays = crate::selected_relays::SavedSetupRelays::default();
        if let Some(bytes) = self.account_home().account_setup_context(&account.label)? {
            let saved = serde_json::from_slice::<super::GeneratedAccountSetupContext>(&bytes)?;
            relays.declared.extend(saved.default_relays);
            relays.declared.extend(saved.inbox_relays);
            relays.selected.extend(saved.bootstrap_relays);
            relays.indexers.extend(saved.discovery_relays);
        }
        if let Some(checkpoint) = records.read_onboarding_checkpoint_for(&account)? {
            // The preview already includes the deployment's current indexers.
            relays.selected.extend(self.without_implicit_indexers(
                &checkpoint,
                checkpoint.options.discovery_relays.clone(),
            ));
            relays.declared.extend(checkpoint.options.default_relays);
            relays.declared.extend(checkpoint.options.inbox_relays);
            // An approved repair publishes to the relays it names.
            if let Some(proposal) = checkpoint.snapshot.proposal {
                relays.declared.extend(proposal.read_relays);
                relays.declared.extend(proposal.write_relays);
            }
        }
        Ok(relays)
    }
}

impl<'a> SetupRecords<'a> {
    pub(super) fn new(app: &'a MarmotApp) -> Self {
        Self { app }
    }
    fn resolve(&self, account_ref: &str) -> Result<AccountSummary, AppError> {
        Ok(self.app.account_home().account(account_ref)?)
    }
    fn peek_onboarding_attempt(
        &self,
        account_ref: &str,
    ) -> Result<(String, OnboardingAttempt), AppError> {
        let account = self.resolve(account_ref)?;
        let attempt = self
            .read_onboarding_checkpoint(&account.label)?
            .ok_or_else(onboarding_error)?
            .attempt();
        Ok((account.account_id_hex, attempt))
    }
    fn onboarding_checkpoint(
        &self,
        account_ref: &str,
    ) -> Result<Option<OnboardingCheckpoint>, AppError> {
        let c = self.read_onboarding_checkpoint(account_ref)?;
        if c.as_ref().is_some_and(|c| c.snapshot.cancellation_pending) {
            return Err(onboarding_error());
        }
        Ok(c)
    }
    fn read_onboarding_checkpoint(
        &self,
        account_ref: &str,
    ) -> Result<Option<OnboardingCheckpoint>, AppError> {
        self.read_onboarding_checkpoint_for(&self.resolve(account_ref)?)
    }
    fn read_onboarding_checkpoint_for(
        &self,
        account: &AccountSummary,
    ) -> Result<Option<OnboardingCheckpoint>, AppError> {
        if self.onboarding_recovery_pending(&account.label)? {
            return Err(onboarding_error());
        }
        let Some(bytes) = self.app.account_home().account_onboarding(&account.label)? else {
            return Ok(None);
        };
        let mut checkpoint = decode_onboarding_checkpoint(&bytes, &account.account_id_hex)?;
        // The historical capability claim is not discovery evidence. Retire
        // it from resumed projections without changing consent or rewriting
        // the retained checkpoint merely because a host read its snapshot.
        checkpoint.snapshot.steps[OnboardingStep::SingleDevice.index()]
            .findings
            .retain(|finding| finding.issue != OnboardingIssue::MultiDeviceUnsupported);
        // Older checkpoints did not offer rechecks of finished steps. Refresh
        // these derived hints before exposing or validating the snapshot, while
        // retaining the offered-action contract, cancellation's sole exit, and
        // pending auto-inbox publication locks.
        checkpoint.sync_finished_step_retry_actions();
        refresh_finding_actions(&mut checkpoint.snapshot);
        Ok(Some(checkpoint))
    }
    fn read_cancelled_onboarding_checkpoint_for(
        &self,
        account: &AccountSummary,
    ) -> Result<Option<OnboardingCheckpoint>, AppError> {
        let Some(bytes) = self
            .app
            .account_home()
            .cancelled_account_onboarding(&account.label)?
        else {
            return Ok(None);
        };
        Ok(Some(decode_onboarding_checkpoint(
            &bytes,
            &account.account_id_hex,
        )?))
    }
    fn read_cancelled_onboarding_checkpoint(
        &self,
        account_ref: &str,
    ) -> Result<Option<OnboardingCheckpoint>, AppError> {
        self.read_cancelled_onboarding_checkpoint_for(&self.resolve(account_ref)?)
    }
    fn onboarding_attempt_live(
        &self,
        account_id: &str,
        attempt: OnboardingAttempt,
    ) -> Result<bool, AppError> {
        Ok(self
            .read_onboarding_checkpoint(account_id)?
            .is_some_and(|c| c.attempt() == attempt && !c.snapshot.cancellation_pending))
    }
    pub(super) fn require_onboarding_complete(&self, account_ref: &str) -> Result<(), AppError> {
        self.require_onboarding_complete_for(&self.resolve(account_ref)?)
    }
    pub(super) fn require_onboarding_complete_for(
        &self,
        account: &AccountSummary,
    ) -> Result<(), AppError> {
        let required = match self.read_onboarding_checkpoint_for(account)? {
            Some(c) => !c.snapshot.ready || c.snapshot.cancellation_pending,
            None => self
                .app
                .account_home()
                .account_setup_state(&account.label)?
                .is_some_and(|s| s.kind == AccountSetupKind::InteractiveIdentity),
        };
        if required {
            return Err(AppError::OnboardingRequired);
        }
        Ok(())
    }
    pub(super) fn onboarding_worker_allowed(&self, account_ref: &str) -> Result<bool, AppError> {
        if self.onboarding_recovery_pending(account_ref)? {
            return Ok(false);
        }
        let checkpoint = self.read_onboarding_checkpoint(account_ref)?;
        if checkpoint
            .as_ref()
            .is_some_and(|c| c.snapshot.cancellation_pending)
        {
            return Ok(false);
        }
        if checkpoint.is_none()
            && self
                .app
                .account_home()
                .account_setup_state(account_ref)?
                .is_some_and(|s| {
                    s.kind == AccountSetupKind::InteractiveIdentity
                        || (s.kind == AccountSetupKind::GeneratedIdentity
                            && s.phase == AccountSetupPhase::LocalStateCreated)
                })
        {
            return Ok(false);
        }
        Ok(checkpoint.is_none_or(|c| {
            let key_package = &c.snapshot.steps[OnboardingStep::KeyPackage.index()];
            c.snapshot.ready
                || matches!(
                    key_package.status,
                    OnboardingStatus::Checking | OnboardingStatus::Passed
                )
                || (key_package.status == OnboardingStatus::WaitingForSigner
                    && key_package.findings.is_empty())
        }))
    }
}

impl AccountSetup<'_> {
    async fn lock_onboarding_checkpoint(
        &self,
        account_ref: &str,
    ) -> Result<(LockedOnboardingAttempt, OnboardingCheckpoint), AppError> {
        let (account_id, attempt) = self.records().peek_onboarding_attempt(account_ref)?;
        let transaction = self
            .app()
            .onboarding_transaction(&account_id)
            .lock_owned()
            .await;
        let checkpoint = self
            .records()
            .onboarding_checkpoint(account_ref)?
            .ok_or_else(onboarding_error)?;
        self.require_captured_attempt(&checkpoint, attempt)?;
        Ok((
            LockedOnboardingAttempt {
                account_id,
                attempt,
                _transaction: transaction,
            },
            checkpoint,
        ))
    }

    fn require_captured_attempt(
        &self,
        checkpoint: &OnboardingCheckpoint,
        attempt: OnboardingAttempt,
    ) -> Result<(), AppError> {
        if checkpoint.attempt() == attempt {
            Ok(())
        } else {
            Err(onboarding_error())
        }
    }
    fn onboarding_state_lock(&self, id: &str) -> Arc<StdMutex<()>> {
        let mut locks = self
            .state
            .onboarding_state
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        locks.retain(|_, lock| lock.strong_count() > 0);
        if let Some(lock) = locks.get(id).and_then(std::sync::Weak::upgrade) {
            return lock;
        }
        let lock = Arc::new(StdMutex::new(()));
        locks.insert(id.to_owned(), Arc::downgrade(&lock));
        lock
    }
    fn require_live_onboarding_attempt(
        &self,
        checkpoint: &OnboardingCheckpoint,
    ) -> Result<(), AppError> {
        if self
            .records()
            .onboarding_attempt_live(&checkpoint.snapshot.account_id_hex, checkpoint.attempt())?
        {
            Ok(())
        } else {
            Err(onboarding_error())
        }
    }
    fn publish_onboarding_retirement(&self, account_id: &str, attempt: OnboardingAttempt) {
        let mut retirements = self
            .state
            .onboarding_retirements
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let sender = retirements
            .entry(account_id.to_owned())
            .or_insert_with(|| watch::channel(None).0);
        if sender.borrow().is_none_or(|retired| {
            retired.epoch != attempt.epoch || retired.revision < attempt.revision
        }) {
            sender.send_replace(Some(attempt));
        }
    }
    fn subscribe_onboarding_retirement(
        &self,
        account_id: &str,
    ) -> watch::Receiver<Option<OnboardingAttempt>> {
        let mut retirements = self
            .state
            .onboarding_retirements
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        retirements
            .entry(account_id.to_owned())
            .or_insert_with(|| watch::channel(None).0)
            .subscribe()
    }
    fn admit_live_onboarding_mutation<T>(
        &self,
        checkpoint: &OnboardingCheckpoint,
        f: impl FnOnce() -> Result<T, AppError>,
    ) -> Result<T, AppError> {
        let state = self.onboarding_state_lock(&checkpoint.snapshot.account_id_hex);
        let _state = state.lock().unwrap_or_else(|p| p.into_inner());
        self.require_live_onboarding_attempt(checkpoint)?;
        f()
    }
    /// Fence only: liveness is guaranteed while this check holds the lock,
    /// not after returning or across a later await. Mutations stay in admission.
    fn require_live_under_state_lock(
        &self,
        checkpoint: &OnboardingCheckpoint,
    ) -> Result<(), AppError> {
        self.admit_live_onboarding_mutation(checkpoint, || Ok(()))
    }
    fn finish_live_onboarding_setup_cleanup(
        &self,
        checkpoint: &mut OnboardingCheckpoint,
    ) -> Result<(), AppError> {
        let state = self.onboarding_state_lock(&checkpoint.snapshot.account_id_hex);
        let _state = state.lock().unwrap_or_else(|p| p.into_inner());
        self.require_live_onboarding_attempt(checkpoint)?;
        let home = self.app().account_home();
        // A later legacy sign-in may have started after completion was
        // persisted. Never clear its unfinished setup as housekeeping.
        if home
            .account_setup_state(&checkpoint.snapshot.account_id_hex)?
            .is_none_or(|s| s.phase == AccountSetupPhase::KeyPackagePublicationConfirmed)
        {
            self.app().complete_account_setup_and_wake(
                &checkpoint.snapshot.account_id_hex,
                &checkpoint.snapshot.account_id_hex,
            )?;
        }
        checkpoint.setup_cleanup_pending = false;
        self.save_onboarding_locked(checkpoint)
    }
    async fn await_while_onboarding_live<T>(
        &self,
        account_id: &str,
        attempt: OnboardingAttempt,
        fut: impl Future<Output = T>,
    ) -> Result<T, AppError> {
        if !self
            .records()
            .onboarding_attempt_live(account_id, attempt)?
        {
            return Err(onboarding_error());
        }
        let mut retired = self.subscribe_onboarding_retirement(account_id);
        tokio::pin!(fut);
        loop {
            if retired.borrow().is_some_and(|retired| {
                retired.epoch != attempt.epoch || retired.revision >= attempt.revision
            }) || !self
                .records()
                .onboarding_attempt_live(account_id, attempt)?
            {
                return Err(onboarding_error());
            }
            tokio::select! {
                biased;
                changed = retired.changed() => {
                    if changed.is_err() {
                        return Err(onboarding_error());
                    }
                }
                result = &mut fut => return Ok(result),
            }
        }
    }
    #[cfg(test)]
    async fn await_onboarding_test_hold(&self, slot: &StdMutex<Option<Arc<OnboardingTestHold>>>) {
        let hold = slot.lock().unwrap_or_else(|p| p.into_inner()).clone();
        if let Some(hold) = hold {
            hold.entered.notify_one();
            hold.release.notified().await;
        }
    }
    #[cfg(test)]
    pub(crate) fn install_onboarding_activation_hold(&self) -> Arc<OnboardingTestHold> {
        let hold = OnboardingTestHold::new();
        *self
            .state
            .onboarding_test_holds
            .activation
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(hold.clone());
        hold
    }
    #[cfg(test)]
    pub(crate) fn install_onboarding_publication_hold(&self) -> Arc<OnboardingTestHold> {
        let hold = OnboardingTestHold::new();
        *self
            .state
            .onboarding_test_holds
            .publication
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(hold.clone());
        hold
    }
    #[cfg(test)]
    pub(crate) fn install_onboarding_setup_cleanup_hold(&self) -> Arc<OnboardingTestHold> {
        let hold = OnboardingTestHold::new();
        *self
            .state
            .onboarding_test_holds
            .setup_cleanup
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(hold.clone());
        hold
    }
    #[cfg(test)]
    pub(crate) fn install_onboarding_worker_reap_hold(&self) -> Arc<OnboardingTestHold> {
        let hold = OnboardingTestHold::new();
        *self
            .state
            .onboarding_test_holds
            .worker_reap
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(hold.clone());
        hold
    }
    #[cfg(test)]
    async fn run_captured_onboarding(
        &self,
        checkpoint: &mut OnboardingCheckpoint,
    ) -> Result<(), AppError> {
        self.run_onboarding_locked(checkpoint).await
    }
    #[cfg(test)]
    pub(crate) fn onboarding_worker_reap_watch_state(
        &self,
        account_id: &str,
    ) -> Option<(bool, usize)> {
        let tasks = self
            .state
            .onboarding_cancellations
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        tasks
            .reaping
            .get(account_id)
            .map(|sender| (*sender.borrow(), sender.receiver_count()))
    }
    #[cfg(test)]
    pub(crate) fn onboarding_owned_handles_finished(&self) -> bool {
        let tasks = self
            .state
            .onboarding_cancellations
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        !tasks.handles.is_empty() && tasks.handles.iter().all(JoinHandle::is_finished)
    }
    #[cfg(test)]
    pub(crate) async fn await_onboarding_owned_handles_finished(&self) {
        let finished = timeout(Duration::from_secs(2), async {
            loop {
                if self.onboarding_owned_handles_finished() {
                    return;
                }
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert!(
            finished.is_ok(),
            "owned onboarding handles did not finish within the test bound"
        );
    }
    #[cfg(test)]
    pub(crate) async fn await_onboarding_worker_reap_with_budget(
        &self,
        account_id: &str,
        budget: Duration,
    ) -> Result<(), AppError> {
        self.await_tracked_worker_reap(account_id, budget).await
    }
    #[cfg(test)]
    pub(crate) fn onboarding_worker_reap_in_flight(&self, account_id: &str) -> bool {
        let tasks = self
            .state
            .onboarding_cancellations
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        tasks
            .reaping
            .get(account_id)
            .is_some_and(|sender| !*sender.borrow())
    }
    fn save_onboarding(&self, checkpoint: &mut OnboardingCheckpoint) -> Result<(), AppError> {
        let state = self.onboarding_state_lock(&checkpoint.snapshot.account_id_hex);
        let _state = state.lock().unwrap_or_else(|p| p.into_inner());
        self.save_onboarding_locked(checkpoint)
    }
    fn create_onboarding_attempt(
        &self,
        checkpoint: &mut OnboardingCheckpoint,
    ) -> Result<(), AppError> {
        let state = self.onboarding_state_lock(&checkpoint.snapshot.account_id_hex);
        let _state = state.lock().unwrap_or_else(|p| p.into_inner());
        self.persist_onboarding_checkpoint(checkpoint, OnboardingPersist::CreateAttempt)
    }
    fn save_onboarding_locked(
        &self,
        checkpoint: &mut OnboardingCheckpoint,
    ) -> Result<(), AppError> {
        self.persist_onboarding_checkpoint(checkpoint, OnboardingPersist::Update)
    }
    fn persist_onboarding_checkpoint(
        &self,
        checkpoint: &mut OnboardingCheckpoint,
        mode: OnboardingPersist,
    ) -> Result<(), AppError> {
        self.shared().lifecycle().ensure_running()?;
        let existing = self
            .records()
            .read_onboarding_checkpoint(&checkpoint.snapshot.account_id_hex)?;
        match mode {
            OnboardingPersist::Update => match &existing {
                Some(existing) if existing.attempt() != checkpoint.attempt() => {
                    return Err(onboarding_error());
                }
                Some(existing) if existing.snapshot.cancellation_pending => {
                    return Err(onboarding_error());
                }
                Some(_) => {}
                None => return Err(onboarding_error()),
            },
            OnboardingPersist::CreateAttempt => {
                let cancelled = self
                    .records()
                    .read_cancelled_onboarding_checkpoint(&checkpoint.snapshot.account_id_hex)?;
                if existing.is_some()
                    || cancelled
                        .as_ref()
                        .is_some_and(|archived| archived.attempt() == checkpoint.attempt())
                {
                    return Err(onboarding_error());
                }
            }
        }
        if checkpoint.snapshot.cancellation_pending {
            checkpoint.snapshot.ready = false;
            for state in &mut checkpoint.snapshot.steps {
                state.actions = vec![OnboardingAction::CancelOnboarding];
            }
        } else {
            checkpoint.sync_finished_step_retry_actions();
            for state in &mut checkpoint.snapshot.steps {
                if !state.actions.contains(&OnboardingAction::CancelOnboarding) {
                    state.actions.push(OnboardingAction::CancelOnboarding);
                }
            }
            if checkpoint.approved
                && let Some(proposal) = &checkpoint.snapshot.proposal
            {
                let state = &mut checkpoint.snapshot.steps[proposal.step.index()];
                state.actions = match state.status {
                    OnboardingStatus::WaitingForSigner => vec![
                        OnboardingAction::ReconnectSigner,
                        OnboardingAction::Retry,
                        OnboardingAction::CancelOnboarding,
                    ],
                    OnboardingStatus::RetryableFailure => {
                        let mut actions = vec![OnboardingAction::Retry];
                        if checkpoint.repair_may_have_published == Some(false) {
                            actions.push(OnboardingAction::CancelRepair);
                            if proposal.step.relay() {
                                actions.push(OnboardingAction::EditRelays);
                            }
                        }
                        actions.push(OnboardingAction::CancelOnboarding);
                        actions
                    }
                    _ => vec![OnboardingAction::CancelOnboarding],
                };
            } else if let Some(pending) = &checkpoint.auto_inbox {
                let state = &mut checkpoint.snapshot.steps[OnboardingStep::InboxRelays.index()];
                state.actions = match state.status {
                    OnboardingStatus::WaitingForSigner => vec![
                        OnboardingAction::ReconnectSigner,
                        OnboardingAction::Retry,
                        OnboardingAction::CancelOnboarding,
                    ],
                    OnboardingStatus::RetryableFailure if pending.send_started() => {
                        let mut actions = vec![OnboardingAction::Retry];
                        if pending.unexposed_sending_refusal(state.status) {
                            actions.push(OnboardingAction::CancelRepair);
                            actions.push(OnboardingAction::EditRelays);
                            actions.push(OnboardingAction::EditDiscoveryRelays);
                        }
                        actions.push(OnboardingAction::CancelOnboarding);
                        actions
                    }
                    OnboardingStatus::RetryableFailure => vec![
                        OnboardingAction::Retry,
                        OnboardingAction::EditDiscoveryRelays,
                        OnboardingAction::CancelOnboarding,
                    ],
                    _ => vec![OnboardingAction::CancelOnboarding],
                };
            } else if checkpoint.snapshot.proposal.is_none() {
                let kp_editable = checkpoint.key_package_write_relays_editable();
                let kp_actions =
                    &mut checkpoint.snapshot.steps[OnboardingStep::KeyPackage.index()].actions;
                kp_actions.retain(|action| *action != OnboardingAction::EditRelays);
                if kp_editable {
                    kp_actions.push(OnboardingAction::EditRelays);
                }
                let relays_state = &checkpoint.snapshot.steps[OnboardingStep::Relays.index()];
                if relays_state.status == OnboardingStatus::Passed {
                    let recommend = kp_editable
                        && checkpoint.recommended_relays_apply(
                            OnboardingStep::Relays,
                            OnboardingStatus::RetryableFailure,
                        );
                    let relays_actions =
                        &mut checkpoint.snapshot.steps[OnboardingStep::Relays.index()].actions;
                    relays_actions.retain(|action| {
                        !matches!(
                            action,
                            OnboardingAction::EditRelays | OnboardingAction::UseRecommendedRelays
                        )
                    });
                    if kp_editable {
                        if recommend {
                            relays_actions.push(OnboardingAction::UseRecommendedRelays);
                        }
                        relays_actions.push(OnboardingAction::EditRelays);
                    }
                }
            }
        }
        if checkpoint.auto_inbox.is_some() || checkpoint.version == AUTO_INBOX_ONBOARDING_VERSION {
            checkpoint.version = AUTO_INBOX_ONBOARDING_VERSION;
        } else if checkpoint.manual_relay_edit
            || checkpoint.version == MANUAL_RELAY_EDIT_ONBOARDING_VERSION
        {
            checkpoint.version = MANUAL_RELAY_EDIT_ONBOARDING_VERSION;
        } else if checkpoint
            .snapshot
            .proposal
            .as_ref()
            .is_some_and(|proposal| proposal.relay_repair.is_some())
            || checkpoint.version == LOSSLESS_RELAY_REPAIR_ONBOARDING_VERSION
        {
            checkpoint.version = LOSSLESS_RELAY_REPAIR_ONBOARDING_VERSION;
        } else if checkpoint.append_relays {
            checkpoint.version = APPEND_ONBOARDING_VERSION;
        }
        checkpoint.snapshot.revision = checkpoint
            .snapshot
            .revision
            .checked_add(1)
            .ok_or_else(onboarding_error)?;
        // Derived advice: recomputed on every save from the retained evidence,
        // so cancelling a proposal or a recheck restores or retires it.
        for step in [OnboardingStep::Relays, OnboardingStep::InboxRelays] {
            let available = self.relay_cleanup_available(checkpoint, step);
            let actions = &mut checkpoint.snapshot.steps[step.index()].actions;
            actions.retain(|action| *action != OnboardingAction::RemoveUnusableRelays);
            if available {
                actions.push(OnboardingAction::RemoveUnusableRelays);
            }
        }
        refresh_finding_actions(&mut checkpoint.snapshot);
        // Mark pauses reported only while the collector counts them, so a
        // grant or configuration later in the attempt still sees the pause.
        let product = self.shared().observer.product();
        let permit = product.collection_permit();
        let reported = checkpoint.reported_pauses.len();
        let pauses = if permit.is_some() {
            // An update's stored checkpoint is this attempt's previous save.
            checkpoint.take_unreported_pauses(existing.as_ref())
        } else {
            Vec::new()
        };
        let saved = serde_json::to_vec(checkpoint)
            .map_err(AppError::from)
            .and_then(|bytes| {
                Ok(self
                    .app()
                    .account_home()
                    .set_account_onboarding(&checkpoint.snapshot.account_id_hex, &bytes)?)
            });
        if let Err(error) = saved {
            checkpoint.reported_pauses.truncate(reported);
            return Err(error);
        }
        if let Some(permit) = &permit {
            for pause in pauses {
                product.onboarding_pause(permit, pause);
            }
        }
        self.app().inner.presentation_signals.catalog_changed();
        let maintenance_gate_changed = existing.as_ref().map_or(
            checkpoint.snapshot.ready || checkpoint.snapshot.cancellation_pending,
            |prev| {
                prev.snapshot.ready != checkpoint.snapshot.ready
                    || prev.snapshot.cancellation_pending
                        != checkpoint.snapshot.cancellation_pending
            },
        );
        if maintenance_gate_changed {
            self.app()
                .inner
                .device_group_wakes
                .maintenance_state_changed(&checkpoint.snapshot.account_id_hex);
        }
        tracing::debug!(target: "marmot_app::onboarding", method = "save_onboarding",
            ready = checkpoint.snapshot.ready, cancellation_pending = checkpoint.snapshot.cancellation_pending,
            passed_count = checkpoint.snapshot.steps.iter().filter(|s| s.status == OnboardingStatus::Passed).count(),
            decision_count = checkpoint.snapshot.steps.iter().filter(|s| s.status == OnboardingStatus::NeedsInput).count(),
            "persisted onboarding progress");
        if let Some(sender) = self
            .state
            .onboarding_updates
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&checkpoint.snapshot.account_id_hex)
        {
            sender.send_replace(checkpoint.snapshot.clone());
        }
        Ok(())
    }
    pub fn onboarding_snapshot(
        &self,
        account_ref: &str,
    ) -> Result<Option<OnboardingSnapshot>, AppError> {
        Ok(self
            .records()
            .read_onboarding_checkpoint(account_ref)?
            .map(|c| c.snapshot))
    }
    pub fn subscribe_onboarding(
        &self,
        account_ref: &str,
    ) -> Result<OnboardingSubscription, AppError> {
        // Lock before reading disk so a concurrent persisted update cannot be
        // lost between snapshot acquisition and receiver registration.
        let mut updates = self
            .state
            .onboarding_updates
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        self.shared().lifecycle().ensure_running()?;
        updates.retain(|_, sender| sender.receiver_count() > 0);
        let snapshot = self
            .onboarding_snapshot(account_ref)?
            .ok_or_else(onboarding_error)?;
        let sender = updates
            .entry(snapshot.account_id_hex.clone())
            .or_insert_with(|| watch::channel(snapshot.clone()).0);
        sender.send_replace(snapshot.clone());
        Ok(OnboardingSubscription {
            snapshot,
            receiver: sender.subscribe(),
        })
    }
    pub(super) fn validate_onboarding_options(
        &self,
        options: &OnboardingOptions,
    ) -> Result<(), AppError> {
        for (endpoints, required) in [
            (&options.default_relays, true),
            (&options.discovery_relays, true),
            (&options.inbox_relays, false),
        ] {
            if (required && endpoints.is_empty())
                || endpoints.len() > MAX_RELAYS
                || self
                    .app()
                    .inner
                    .relay_plane
                    .classify_relay_endpoints(endpoints.clone())
                    .iter()
                    .any(|c| c.policy != RelayEndpointPolicy::Allowed)
            {
                return Err(onboarding_error());
            }
        }
        Ok(())
    }
    fn initialize_onboarding(
        &self,
        account: &AccountSummary,
        options: OnboardingOptions,
    ) -> Result<OnboardingSnapshot, AppError> {
        if let Some(mut existing) = self.records().onboarding_checkpoint(&account.label)? {
            if existing.snapshot.ready
                && self
                    .app()
                    .account_home()
                    .account_setup_state(&account.label)?
                    .is_some_and(|s| {
                        s.kind != AccountSetupKind::InteractiveIdentity
                            && !(existing.setup_cleanup_pending
                                && s.phase == AccountSetupPhase::KeyPackagePublicationConfirmed)
                    })
            {
                return Err(onboarding_error());
            }
            self.app().restrict_account_to_selected_relays(
                &account.label,
                options.selected_relays_only,
            )?;
            if account.signed_out && existing.snapshot.ready {
                // A completed checkpoint can carry an optional unsigned cleanup.
                // Fresh checks must not stop at its now-stale preview revision.
                // Never discard an approved or signed publication on this path.
                if existing.approved
                    || existing.signed_repair.is_some()
                    || existing.auto_inbox.is_some()
                {
                    return Err(onboarding_error());
                }
                existing.options.create_missing_inbox_list = options.create_missing_inbox_list;
                existing.options.pass_device_notice_when_none_found =
                    options.pass_device_notice_when_none_found;
                existing.snapshot.proposal = None;
                existing.append_relays = false;
                existing.manual_relay_edit = false;
                existing.single_device_acknowledged = false;
                existing.stale_device_acknowledgment = None;
                existing.inbox_auth_probe = None;
                existing.snapshot.single_device_notice = None;
                existing.snapshot.created_inbox_list = None;
                existing.seen_signed_inbox_list = false;
                existing.auto_inbox_declined = false;
                for index in 0..STEP_COUNT {
                    let step = existing.snapshot.steps[index].step;
                    existing.set(step, OnboardingStatus::Pending, Vec::new());
                }
                self.save_onboarding(&mut existing)?;
            }
            return Ok(existing.snapshot);
        }
        let setup = self
            .app()
            .account_home()
            .account_setup_state(&account.label)?;
        let cancelled = match self
            .records()
            .read_cancelled_onboarding_checkpoint_for(account)?
        {
            None => None,
            Some(checkpoint) if checkpoint.snapshot.cancellation_pending && account.signed_out => {
                Some(checkpoint)
            }
            Some(_) => return Err(onboarding_error()),
        };
        if (setup
            .as_ref()
            .is_some_and(|s| s.kind != AccountSetupKind::InteractiveIdentity)
            && cancelled.is_none())
            || (setup.is_none() && !account.signed_out)
        {
            return Err(onboarding_error());
        }
        // Recovery always leaves a v4 tombstone before opening admission. A
        // missing tombstone cannot reset numbers within the completed epoch.
        if cancelled.is_none()
            && self
                .records()
                .read_onboarding_recovery(&account.label)?
                .is_some()
        {
            return Err(onboarding_error());
        }
        let high_water = cancelled
            .as_ref()
            .map(OnboardingCheckpoint::high_water)
            .unwrap_or(0);
        let attempt = high_water.checked_add(1).ok_or_else(onboarding_error)?;
        self.app()
            .restrict_account_to_selected_relays(&account.label, options.selected_relays_only)?;
        let mut checkpoint =
            OnboardingCheckpoint::new_attempt(account, options, attempt, high_water);
        checkpoint.snapshot.recovery_epoch = cancelled
            .as_ref()
            .and_then(|c| c.snapshot.recovery_epoch.clone());
        if checkpoint.snapshot.recovery_epoch.is_some() {
            checkpoint.version = RECOVERED_ONBOARDING_VERSION;
        }
        self.create_onboarding_attempt(&mut checkpoint)?;
        Ok(checkpoint.snapshot)
    }
    /// Import only the identity. No relay records or KeyPackages are published.
    /// A retained account/checkpoint is returned even if later checks fail.
    pub async fn begin_onboarding(
        &self,
        nsec: Zeroizing<String>,
        options: OnboardingOptions,
    ) -> Result<OnboardingSnapshot, AppError> {
        self.shared().lifecycle().ensure_running()?;
        self.validate_onboarding_options(&options)?;
        let id = AccountHome::account_id_for_secret(&nsec)?;
        let transaction = self.app().onboarding_transaction(&id);
        let _transaction = transaction.lock().await;
        let _workers = self.manager.lock_worker_transaction().await;
        let snapshot = match self.app().account_home().account(&id) {
            Ok(account) if account.local_signing => {
                refuse_unlinked(&account)?;
                // Reset a completed checkpoint before import clears signed_out.
                // A crash between the two writes must leave the account gated.
                let snapshot = self.initialize_onboarding(&account, options)?;
                self.app()
                    .account_home()
                    .import_account_idempotent(&account.label, &nsec)?;
                snapshot
            }
            Ok(_) => return Err(onboarding_error()),
            Err(AccountHomeError::UnknownAccount(_)) => {
                let account = self
                    .app()
                    .account_home()
                    .import_nostr_account_for_onboarding(&nsec)?
                    .account()
                    .clone();
                self.initialize_onboarding(&account, options)?
            }
            Err(error) => return Err(error.into()),
        };
        self.manager.clear_startup_retry(&snapshot.account_id_hex);
        self.manager
            .reconcile_locked_report_for(Some(&snapshot.account_id_hex))
            .await?
            .for_account(&snapshot.account_id_hex)?;
        Ok(snapshot)
    }
    pub async fn begin_external_signer_onboarding<S: crate::ExternalAccountSigner + 'static>(
        &self,
        public_key: String,
        signer: S,
        options: OnboardingOptions,
    ) -> Result<OnboardingSnapshot, AppError> {
        self.shared().lifecycle().ensure_running()?;
        self.validate_onboarding_options(&options)?;
        let id = AccountHome::account_id_for_public_key(&public_key)?;
        if signer
            .get_public_key()
            .await
            .map_err(crate::external_signer_public_key_error)?
            .to_hex()
            != id
        {
            return Err(AppError::ExternalSignerMismatch);
        }
        let transaction = self.app().onboarding_transaction(&id);
        let _transaction = transaction.lock().await;
        let _workers = self.manager.lock_worker_transaction().await;
        // Existing identities must be gated before promotion can clear their
        // signed-out state, and before signer registration makes them runnable.
        let snapshot = match self.app().account_home().account(&id) {
            Ok(account) => {
                refuse_unlinked(&account)?;
                let snapshot = self.initialize_onboarding(&account, options)?;
                self.app()
                    .account_home()
                    .add_external_signer_account(&public_key)?;
                snapshot
            }
            Err(AccountHomeError::UnknownAccount(_)) => {
                // Record ownership of this setup before making the external
                // account visible, just as the nsec import path does.
                let pending = AccountSummary {
                    label: id.clone(),
                    account_id_hex: id.clone(),
                    local_signing: false,
                    external_signing: true,
                    signed_out: false,
                    unlinked: false,
                };
                self.app().account_home().begin_account_setup_with(
                    &pending,
                    false,
                    AccountSetupKind::InteractiveIdentity,
                    AccountSetupPhase::LocalStateCreated,
                )?;
                let account = self
                    .app()
                    .account_home()
                    .add_external_signer_account(&public_key)?;
                self.initialize_onboarding(&account, options)?
            }
            Err(error) => return Err(error.into()),
        };
        self.manager.clear_startup_retry(&snapshot.account_id_hex);
        self.manager
            .reconcile_locked_report_for(Some(&snapshot.account_id_hex))
            .await?
            .for_account(&snapshot.account_id_hex)?;
        drop(_workers);
        self.app().register_external_signer(&id, signer).await?;
        Ok(snapshot)
    }
    pub(super) async fn begin_nip46_onboarding_adopted(
        &self,
        public_key: PublicKey,
        session: crate::Nip46Session,
        generation: u64,
        options: OnboardingOptions,
    ) -> Result<OnboardingSnapshot, AppError> {
        let id = public_key.to_hex();
        let observer = (session.clone(), generation);
        let transaction = self.app().onboarding_transaction(&id);
        let _transaction = crate::Nip46Session::during_adoption(Some(&observer), async {
            Ok(transaction.lock().await)
        })
        .await?;
        let _workers = crate::Nip46Session::during_adoption(Some(&observer), async {
            Ok(self.manager.lock_worker_transaction().await)
        })
        .await?;
        self.shared().lifecycle().ensure_running()?;
        self.app().ensure_storage_open("NIP-46 adoption")?;

        let existing = match self.app().account_home().account(&id) {
            Ok(account) => {
                refuse_unlinked(&account)?;
                if account.local_signing {
                    return Err(onboarding_error());
                }
                Some(account)
            }
            Err(AccountHomeError::UnknownAccount(_)) => None,
            Err(error) => return Err(error.into()),
        };

        #[cfg(test)]
        self.shared().run_external_setup_hook();
        let previous_onboarding = match &existing {
            Some(account) => self
                .app()
                .account_home()
                .account_onboarding(&account.label)?,
            None => None,
        };
        let (account, origin) = self
            .app()
            .account_home()
            .prepare_external_signer_for_onboarding(&id, existing.as_ref())?;
        let account_label = account.label.clone();
        let was_signed_out = account.signed_out;
        let mut onboarding_mutated = false;
        let mut cleared_signed_out = false;
        let mut binding: Option<Nip46Binding> = None;

        let setup = async {
            let snapshot = self.initialize_onboarding(&account, options)?;
            onboarding_mutated = was_signed_out;

            let accounts = self.manager.clone();
            let label = account.label.clone();
            let bind_session = session.clone();
            binding = blocking_app_task(move || {
                accounts.track_nip46_session(&label, bind_session, generation)
            })
            .await?;

            if was_signed_out {
                self.app()
                    .account_home()
                    .set_account_signed_out(&account.label, false)?;
                cleared_signed_out = true;
            }
            self.app().inner.presentation_signals.catalog_changed();

            self.manager.clear_startup_retry(&snapshot.account_id_hex);
            crate::Nip46Session::during_adoption(Some(&observer), async {
                self.manager
                    .reconcile_locked_report_for(Some(&snapshot.account_id_hex))
                    .await?
                    .for_account(&snapshot.account_id_hex)
            })
            .await?;
            Ok(snapshot)
        }
        .await;

        match setup {
            Ok(snapshot) => Ok(snapshot),
            Err(error) => {
                // Undo every applied step in reverse order before surfacing the
                // original error, so a failed bind, checkpoint init, or
                // reconciliation never leaves an orphaned credential or an
                // ungated runnable account.
                let mut rollback_err: Option<AppError> = None;
                let mut record_err = |res: Result<(), AppError>| {
                    if let Err(err) = res
                        && rollback_err.is_none()
                    {
                        rollback_err = Some(err);
                    }
                };
                if cleared_signed_out {
                    record_err(
                        self.app()
                            .account_home()
                            .set_account_signed_out(&account_label, true)
                            .map(drop)
                            .map_err(AppError::from),
                    );
                }
                if let Some(binding) = binding {
                    record_err(
                        blocking_app_task(move || {
                            binding
                                .session
                                .unbind_account(
                                    &binding.previous,
                                    binding.previous_signer,
                                    binding.generation,
                                )
                                .map_err(AppError::from)
                        })
                        .await,
                    );
                }
                match origin {
                    ExternalSetupOrigin::Created => {
                        self.state.account_removed(&id);
                        self.app().inner.presentation_signals.catalog_changed();
                        if let Some(rollback) = rollback_err {
                            let _ = self
                                .manager
                                .rollback_account_after_setup_failure::<()>(&account_label, error);
                            return Err(rollback);
                        }
                        return self
                            .manager
                            .rollback_account_after_setup_failure(&account_label, error);
                    }
                    ExternalSetupOrigin::Existing | ExternalSetupOrigin::Promoted => {
                        if origin == ExternalSetupOrigin::Promoted {
                            record_err(
                                self.app()
                                    .account_home()
                                    .revert_external_signer_upgrade(&account_label)
                                    .map_err(AppError::from),
                            );
                        }
                        if onboarding_mutated {
                            record_err(
                                self.app()
                                    .account_home()
                                    .restore_account_onboarding(
                                        &account_label,
                                        previous_onboarding.as_deref(),
                                    )
                                    .map_err(AppError::from),
                            );
                        }
                        record_err(self.manager.reconcile_nip46_cleanup_locked(&id).await);
                    }
                }
                self.app().inner.presentation_signals.catalog_changed();
                if let Some(rollback) = rollback_err {
                    return Err(rollback);
                }
                Err(error)
            }
        }
    }
    fn refresh_stale_prerequisites(
        &self,
        c: &mut OnboardingCheckpoint,
        always_save: bool,
    ) -> Result<(), AppError> {
        // A long pause cannot turn a historical reachability check into
        // evidence for today's publication route. It does not withdraw the
        // user's device acknowledgment: discovery reruns, and asks again
        // only if it shows something the user has not acknowledged.
        let acknowledged = match &c.snapshot.single_device_notice {
            Some(notice) if c.single_device_acknowledged => Some(AcknowledgedDeviceNotice {
                notice: notice.clone(),
                findings: c.snapshot.steps[OnboardingStep::SingleDevice.index()]
                    .findings
                    .clone(),
            }),
            _ => c.stale_device_acknowledgment.clone(),
        };
        let mut rechecked = false;
        for index in 0..OnboardingStep::SingleDevice.index() {
            if c.snapshot.steps[index].status == OnboardingStatus::Passed
                && c.snapshot.steps[index]
                    .checked_at
                    .is_none_or(|at| unix_now_seconds().saturating_sub(at) > CHECK_MAX_AGE)
            {
                let step = c.snapshot.steps[index].step;
                c.reset_step(step);
                c.reset_step(OnboardingStep::SingleDevice);
                c.reset_step(OnboardingStep::KeyPackage);
                rechecked = true;
            }
        }
        if rechecked {
            c.stale_device_acknowledgment = acknowledged;
        }
        if always_save || rechecked {
            self.save_onboarding(c)?;
        }
        Ok(())
    }
    /// The directory turns source endpoints into bootstrap routes for later
    /// publications. Keep implicit indexers out of that cache even before
    /// restriction, without changing any saved publication receipts.
    fn ingest_onboarding_directory_event(
        &self,
        c: &OnboardingCheckpoint,
        endpoints: Vec<String>,
        event: NostrTransportEvent,
    ) -> Result<(), AppError> {
        let bootstrap = self.app().without_implicit_indexers(c, endpoints);
        self.app()
            .directory()
            .ingest_directory_relay_event(DirectoryRelayEventRecord {
                endpoints: bootstrap.into_iter().map(TransportEndpoint).collect(),
                event,
            })?;
        Ok(())
    }

    fn apply_checked_step(
        &self,
        c: &mut OnboardingCheckpoint,
        step: OnboardingStep,
        status: OnboardingStatus,
        findings: Vec<OnboardingFinding>,
        event: Option<NostrTransportEvent>,
    ) -> Result<(), AppError> {
        if step == OnboardingStep::InboxRelays {
            if event.is_some() {
                c.seen_signed_inbox_list = true;
            }
            if c.snapshot
                .created_inbox_list
                .as_ref()
                .is_some_and(|created| event.as_ref().is_some_and(|e| e.id != created.event_id))
            {
                c.snapshot.created_inbox_list = None;
            }
        }
        c.records[step.index()] = event.clone();
        if let Some(event) = event {
            self.ingest_onboarding_directory_event(c, self.onboarding_discovery(c).0, event)?;
        }
        c.set(step, status, findings);
        if step == OnboardingStep::Relays && c.relay_answers.relay_list.is_some() {
            // This check is as old as the lookup it reused.
            let checked_at = &mut c.snapshot.steps[step.index()].checked_at;
            *checked_at = checked_at.map(|at| at.min(c.relay_answers.since));
        }
        Ok(())
    }
    /// Run pending checks until a decision or retry is needed. Cancelling this
    /// future is safe: the next call retries its last checkpointed operation.
    pub async fn run_onboarding(&self, account_ref: &str) -> Result<OnboardingSnapshot, AppError> {
        let (_locked, mut c) = self.lock_onboarding_checkpoint(account_ref).await?;
        self.run_onboarding_locked(&mut c).await?;
        Ok(c.snapshot)
    }
    async fn run_onboarding_locked(&self, c: &mut OnboardingCheckpoint) -> Result<(), AppError> {
        self.shared().lifecycle().ensure_running()?;
        if c.snapshot.ready {
            // Completion is checkpointed before journal cleanup; a crash in
            // between must leave only idempotent housekeeping to resume.
            if c.setup_cleanup_pending {
                #[cfg(test)]
                self.await_onboarding_test_hold(&self.state.onboarding_test_holds.setup_cleanup)
                    .await;
                self.finish_live_onboarding_setup_cleanup(c)?;
            }
            return Ok(());
        }
        // An automatic list no relay received needs approval once the account is
        // restricted. One that may be out is finished with its exact bytes.
        if c.auto_inbox
            .as_ref()
            .is_some_and(|pending| pending.may_have_published == Some(false))
            && !self
                .app()
                .account_allows_public_indexers(&c.snapshot.account_id_hex)
        {
            c.auto_inbox = None;
            c.set(
                OnboardingStep::InboxRelays,
                OnboardingStatus::Pending,
                Vec::new(),
            );
        }
        if !c.approved && c.snapshot.proposal.is_none() && c.auto_inbox.is_none() {
            self.refresh_stale_prerequisites(c, true)?;
        }
        if c.approved {
            self.require_live_onboarding_attempt(c)?;
            if !self.publish_onboarding_repair(c).await? {
                return Ok(());
            }
        } else if c.auto_inbox.is_some() {
            self.require_live_onboarding_attempt(c)?;
            if !self.drive_pending_auto_inbox(c, false).await? {
                return Ok(());
            }
            // A paused auto-inbox retry may succeed after earlier prerequisites
            // expired; refresh them before advancing to SingleDevice/KeyPackage.
            self.refresh_stale_prerequisites(c, false)?;
        } else if c.snapshot.proposal.is_some() {
            return Ok(());
        }
        for index in 0..STEP_COUNT {
            let step = c.snapshot.steps[index].step;
            match c.snapshot.steps[index].status {
                OnboardingStatus::Passed | OnboardingStatus::Skipped => continue,
                OnboardingStatus::NeedsInput
                | OnboardingStatus::RetryableFailure
                | OnboardingStatus::WaitingForSigner => return Ok(()),
                _ => {}
            }
            c.set(step, OnboardingStatus::Checking, Vec::new());
            self.save_onboarding(c)?;
            self.require_live_onboarding_attempt(c)?;
            if step == OnboardingStep::SingleDevice {
                let account_id = c.snapshot.account_id_hex.clone();
                let attempt = c.attempt();
                self.await_while_onboarding_live(
                    &account_id,
                    attempt,
                    self.check_onboarding_single_device(c),
                )
                .await??;
                self.require_live_onboarding_attempt(c)?;
            } else if step == OnboardingStep::KeyPackage {
                let account = self.records().resolve(&c.snapshot.account_id_hex)?;
                if account.external_signing
                    && !self.app().has_external_signer(&account.account_id_hex)
                {
                    c.set(
                        step,
                        OnboardingStatus::WaitingForSigner,
                        vec![finding(OnboardingIssue::SignerUnavailable)],
                    );
                } else {
                    self.admit_live_onboarding_mutation(c, || {
                        if self
                            .app()
                            .account_home()
                            .account_setup_state(&account.label)?
                            .is_none()
                        {
                            self.app().account_home().begin_account_setup_with(
                                &account,
                                false,
                                if account.external_signing {
                                    AccountSetupKind::ExternalSigner
                                } else {
                                    AccountSetupKind::ImportedIdentity
                                },
                                AccountSetupPhase::KeyPackagePublicationStarted,
                            )?;
                        } else {
                            self.app().account_home().set_account_setup_phase(
                                &account.label,
                                AccountSetupPhase::KeyPackagePublicationStarted,
                            )?;
                        }
                        Ok(())
                    })?;
                    if account.external_signing {
                        c.set(step, OnboardingStatus::WaitingForSigner, Vec::new());
                        self.save_onboarding(c)?;
                    }
                    self.require_live_onboarding_attempt(c)?;
                    #[cfg(test)]
                    self.await_onboarding_test_hold(&self.state.onboarding_test_holds.activation)
                        .await;
                    let account = self.admit_live_onboarding_mutation(c, || {
                        Ok(self
                            .app()
                            .account_home()
                            .set_account_signed_out(&account.label, false)?)
                    })?;
                    match self
                        .manager
                        .publish_initial_key_package_for_account(&account)
                        .await
                    {
                        Ok(_) => {
                            self.admit_live_onboarding_mutation(c, || {
                                self.app().account_home().set_account_setup_phase(
                                    &account.label,
                                    AccountSetupPhase::KeyPackagePublicationConfirmed,
                                )?;
                                Ok(())
                            })?;
                            c.set(step, OnboardingStatus::Passed, Vec::new());
                        }
                        Err(error) => {
                            if self.require_live_onboarding_attempt(c).is_err() {
                                return Err(onboarding_error());
                            }
                            set_key_package_operation_error(c, account.external_signing, &error);
                        }
                    }
                }
            } else {
                let account_id = c.snapshot.account_id_hex.clone();
                let attempt = c.attempt();
                let outcome = self
                    .await_while_onboarding_live(
                        &account_id,
                        attempt,
                        self.check_onboarding_step_outcome(c, step),
                    )
                    .await??;
                self.require_live_onboarding_attempt(c)?;
                match outcome {
                    StepCheckOutcome::Checked {
                        status,
                        findings,
                        event,
                    } => {
                        self.apply_checked_step(c, step, status, findings, event)?;
                    }
                    StepCheckOutcome::CreateMissingInbox(candidate) => {
                        if !self.begin_auto_inbox_creation(c, candidate).await? {
                            if self.require_live_onboarding_attempt(c).is_ok() {
                                self.manager
                                    .reconcile_for_account(&c.snapshot.account_id_hex)
                                    .await?;
                            }
                            return Ok(());
                        }
                        continue;
                    }
                }
            }
            self.require_live_onboarding_attempt(c)?;
            if c.snapshot.ready {
                c.setup_cleanup_pending = true;
            }
            self.save_onboarding(c)?;
            if c.snapshot.steps[index].status != OnboardingStatus::Passed {
                self.manager
                    .reconcile_for_account(&c.snapshot.account_id_hex)
                    .await?;
                return Ok(());
            }
        }
        if c.snapshot.ready {
            #[cfg(test)]
            self.await_onboarding_test_hold(&self.state.onboarding_test_holds.setup_cleanup)
                .await;
            self.finish_live_onboarding_setup_cleanup(c)?;
        }
        Ok(())
    }
    pub async fn retry_onboarding_step(
        &self,
        account_ref: &str,
        step: OnboardingStep,
    ) -> Result<OnboardingSnapshot, AppError> {
        let (locked, mut c) = self.lock_onboarding_checkpoint(account_ref).await?;
        if !c.snapshot.steps[step.index()]
            .actions
            .contains(&OnboardingAction::Retry)
        {
            return Err(onboarding_error());
        }
        if c.approved || (c.auto_inbox.is_some() && step == OnboardingStep::InboxRelays) {
            self.manager.reset_startup_retry(&locked.account_id).await;
            self.run_onboarding_locked(&mut c).await?;
        } else {
            if c.auto_inbox
                .as_ref()
                .is_some_and(auto_inbox::PendingAutoInbox::send_started)
            {
                return Err(onboarding_error());
            }
            c.auto_inbox = None;
            c.snapshot.proposal = None;
            // Rechecking earlier prerequisites invalidates publication readiness.
            // Only explicitly retrying a skipped step revokes that skip.
            if c.snapshot.steps[step.index()].status == OnboardingStatus::Skipped {
                c.set(step, OnboardingStatus::Pending, Vec::new());
            }
            for index in step.index()..STEP_COUNT {
                c.reset_step(c.snapshot.steps[index].step);
            }
            self.save_onboarding(&mut c)?;
            self.manager
                .retry_and_reconcile_for_account(&locked.account_id)
                .await?;
            self.run_onboarding_locked(&mut c).await?;
        }
        Ok(c.snapshot)
    }
    /// Retry discovery through these explicit choices, even on a restricted
    /// account. Published relay declarations stay unchanged. Only unrestricted
    /// accounts can automatically create a missing inbox list.
    pub async fn set_onboarding_discovery_relays(
        &self,
        account_ref: &str,
        discovery_relays: Vec<String>,
    ) -> Result<OnboardingSnapshot, AppError> {
        let (locked, mut c) = self.lock_onboarding_checkpoint(account_ref).await?;
        let inbox_status = c.snapshot.steps[OnboardingStep::InboxRelays.index()].status;
        if c.approved
            || c.auto_inbox
                .as_ref()
                .is_some_and(|p| p.send_started() && !p.unexposed_sending_refusal(inbox_status))
        {
            return Err(onboarding_error());
        }
        let options = OnboardingOptions {
            discovery_relays,
            ..c.options.clone()
        };
        self.validate_onboarding_options(&options)?;
        c.options = options;
        c.explicit_discovery = true;
        c.auto_inbox = None;
        c.auto_inbox_declined = false;
        c.snapshot.proposal = None;
        c.snapshot.created_inbox_list = None;
        for index in 0..STEP_COUNT {
            if c.snapshot.steps[index].status != OnboardingStatus::Skipped {
                let step = c.snapshot.steps[index].step;
                c.reset_step(step);
            }
        }
        self.save_onboarding(&mut c)?;
        self.manager
            .retry_and_reconcile_for_account(&locked.account_id)
            .await?;
        self.run_onboarding_locked(&mut c).await?;
        Ok(c.snapshot)
    }
    pub async fn continue_onboarding_without(
        &self,
        account_ref: &str,
        step: OnboardingStep,
    ) -> Result<OnboardingSnapshot, AppError> {
        let (locked, mut c) = self.lock_onboarding_checkpoint(account_ref).await?;
        if c.approved
            || c.auto_inbox.is_some()
            || !step.optional()
            || !c.snapshot.steps[step.index()]
                .actions
                .contains(&OnboardingAction::ContinueWithout)
        {
            return Err(onboarding_error());
        }
        c.set(step, OnboardingStatus::Skipped, Vec::new());
        self.save_onboarding(&mut c)?;
        self.manager.reset_startup_retry(&locked.account_id).await;
        self.run_onboarding_locked(&mut c).await?;
        Ok(c.snapshot)
    }
}

fn is_onboarding_signer_unavailable(error: &AppError) -> bool {
    match error {
        AppError::ExternalSignerUnavailable(_) => true,
        AppError::Nip46(err) if err.is_unavailable() => true,
        AppError::Publish(message) => crate::Nip46Error::is_signer_unavailable_message(message),
        AppError::Session(err) => {
            crate::Nip46Error::is_signer_unavailable_message(&err.to_string())
        }
        AppError::Account(marmot_session::AccountError::KeyPackage(kp))
            if !kp.endpoint_failures.is_empty() =>
        {
            false
        }
        AppError::Account(err) => {
            crate::Nip46Error::is_signer_unavailable_message(&err.to_string())
        }
        AppError::Transport(TransportAdapterError::PublishEndpoints(_)) => false,
        AppError::Transport(err) => {
            crate::Nip46Error::is_signer_unavailable_message(&err.to_string())
        }
        _ => false,
    }
}

fn onboarding_external_signer_error(
    account: &AccountSummary,
    error: transport_nostr_peeler::MarmotSignerError,
    context: &str,
) -> AppError {
    let app_error = crate::external_signer_error(error, context);
    if account.external_signing && is_onboarding_signer_unavailable(&app_error) {
        AppError::ExternalSignerUnavailable(account.account_id_hex.clone())
    } else {
        app_error
    }
}

fn onboarding_transport_signer_error(
    account: &AccountSummary,
    error: TransportAdapterError,
) -> AppError {
    let app_error = AppError::from(error);
    if account.external_signing && is_onboarding_signer_unavailable(&app_error) {
        AppError::ExternalSignerUnavailable(account.account_id_hex.clone())
    } else {
        app_error
    }
}

fn set_operation_error(c: &mut OnboardingCheckpoint, step: OnboardingStep, error: &AppError) {
    let (status, issue) = match error {
        AppError::ExternalSignerUnavailable(_) => (
            OnboardingStatus::WaitingForSigner,
            OnboardingIssue::SignerUnavailable,
        ),
        AppError::Nip46(err) if err.is_unavailable() => (
            OnboardingStatus::WaitingForSigner,
            OnboardingIssue::SignerUnavailable,
        ),
        AppError::ExternalSignerRejected
        | AppError::Nip46(crate::Nip46Error::Rejected | crate::Nip46Error::Cancelled) => (
            OnboardingStatus::WaitingForSigner,
            OnboardingIssue::SignerRejected,
        ),
        _ => (
            OnboardingStatus::RetryableFailure,
            OnboardingIssue::PublicationFailed,
        ),
    };
    let failure = if c.approved || c.auto_inbox.is_some() {
        finding(issue).in_context(
            OnboardingFindingContext::RepairPublication,
            OnboardingCheckPurpose::EventPublication,
        )
    } else {
        finding(issue)
    };
    c.set(step, status, vec![failure]);
}

#[derive(Clone)]
struct CompletedInspectionSource {
    endpoint: String,
    /// Verified event IDs returned by this relay's completed EOSE reply.
    event_ids: Vec<String>,
}

#[derive(Clone)]
struct OnboardingInspection {
    records: Vec<NostrTransportEvent>,
    record_endpoints: HashMap<String, Vec<String>>,
    failures: Vec<OnboardingFinding>,
    completed: HashMap<String, CompletedInspectionSource>,
}

impl OnboardingInspection {
    /// The newest record that is not dated in the future.
    fn newest_record(&self) -> Option<&NostrTransportEvent> {
        let max_created_at = unix_now_seconds().saturating_add(FUTURE_CLOCK_SKEW);
        self.records.iter().find(|e| e.created_at <= max_created_at)
    }

    /// Add the records of an earlier lookup of the same kind.
    fn add_records(&mut self, earlier: Self) {
        self.records.extend(earlier.records);
        self.records.sort_by(|a, b| b.version().cmp(&a.version()));
        self.records.dedup_by(|a, b| a.id == b.id);
        for (id, endpoints) in earlier.record_endpoints {
            let known = self.record_endpoints.entry(id).or_default();
            known.extend(endpoints);
        }
    }
}

fn is_transport_failure(issue: OnboardingIssue) -> bool {
    matches!(
        issue,
        OnboardingIssue::Unreachable | OnboardingIssue::TimedOut
    )
}

fn partition_future_records(
    records: Vec<NostrTransportEvent>,
    record_endpoints: &HashMap<String, Vec<String>>,
    now: u64,
) -> (Vec<NostrTransportEvent>, Vec<OnboardingFinding>) {
    let max_created_at = now.saturating_add(FUTURE_CLOCK_SKEW);
    let mut eligible = Vec::with_capacity(records.len());
    let mut saw_future = false;
    let mut future_endpoints = BTreeSet::new();
    for event in records {
        if event.created_at > max_created_at {
            saw_future = true;
            if let Some(endpoints) = record_endpoints.get(&event.id) {
                for endpoint in endpoints {
                    future_endpoints.insert(endpoint.clone());
                }
            }
        } else {
            eligible.push(event);
        }
    }
    if !saw_future {
        return (eligible, Vec::new());
    }
    let future_findings = if future_endpoints.is_empty() {
        vec![finding(OnboardingIssue::FutureDated).in_context(
            OnboardingFindingContext::PublishedDeclaration,
            OnboardingCheckPurpose::DeclarationValidation,
        )]
    } else {
        future_endpoints
            .into_iter()
            .map(|endpoint| OnboardingFinding {
                endpoint: Some(endpoint),
                ..finding(OnboardingIssue::FutureDated).in_context(
                    OnboardingFindingContext::PublishedDeclaration,
                    OnboardingCheckPurpose::DeclarationValidation,
                )
            })
            .collect()
    };
    (eligible, future_findings)
}

fn connectivity_recheck_source(
    discovery_completed: Option<&HashMap<String, CompletedInspectionSource>>,
    declared_keys: &HashSet<String>,
) -> Option<String> {
    let completed = discovery_completed?;
    completed
        .iter()
        .filter(|(key, _)| !declared_keys.contains(*key))
        .min_by(|(a, _), (b, _)| a.cmp(b))
        .or_else(|| completed.iter().min_by(|(a, _), (b, _)| a.cmp(b)))
        .map(|(_, source)| source.endpoint.clone())
}

fn publish_endpoint_failure_issue(
    failure: &cgka_traits::TransportEndpointFailure,
) -> OnboardingIssue {
    use cgka_traits::{
        TransportEndpointFailureKind as Kind, TransportEndpointRejectionCategory as Cat,
    };
    match failure.rejection_category {
        Some(Cat::RateLimited) => OnboardingIssue::RateLimited,
        Some(Cat::AuthRequired) => OnboardingIssue::AuthenticationRequired,
        Some(
            Cat::Blocked
            | Cat::Restricted
            | Cat::Pow
            | Cat::Invalid
            | Cat::Unsupported
            | Cat::TooLarge,
        ) => OnboardingIssue::AccessRestricted,
        Some(Cat::Error) => OnboardingIssue::Unreachable,
        Some(Cat::Duplicate) => OnboardingIssue::PublicationFailed,
        None => match failure.kind {
            Kind::TerminalRejected => OnboardingIssue::AccessRestricted,
            Kind::NotExposed | Kind::RetryableUnavailable => OnboardingIssue::Unreachable,
            Kind::PossiblyExposed => {
                let reason = failure.reason.to_ascii_lowercase();
                if reason.contains("timed out") || reason.contains("timeout") {
                    OnboardingIssue::TimedOut
                } else {
                    OnboardingIssue::Unreachable
                }
            }
        },
    }
}

fn endpoint_failure_definitively_not_published(
    failure: &cgka_traits::TransportEndpointFailure,
) -> bool {
    use cgka_traits::{
        TransportEndpointFailureKind as Kind, TransportEndpointRejectionCategory as Cat,
    };
    match failure.kind {
        Kind::NotExposed => true,
        Kind::TerminalRejected => failure.rejection_category != Some(Cat::Duplicate),
        Kind::RetryableUnavailable => {
            failure.pre_send
                || matches!(
                    failure.rejection_category,
                    Some(Cat::RateLimited | Cat::AuthRequired)
                )
        }
        Kind::PossiblyExposed => false,
    }
}

fn attempt_may_have_published(
    endpoints: &[TransportEndpoint],
    failures: &[cgka_traits::TransportEndpointFailure],
) -> bool {
    if endpoints.is_empty() || failures.is_empty() {
        return true;
    }
    !endpoints.iter().all(|target| {
        let target_key = canonical_relay(&target.0);
        let mut matched = false;
        for failure in failures
            .iter()
            .filter(|failure| canonical_relay(&failure.endpoint.0) == target_key)
        {
            matched = true;
            if !endpoint_failure_definitively_not_published(failure) {
                return false;
            }
        }
        matched
    })
}

fn publish_failure_findings(
    context: OnboardingFindingContext,
    capabilities: Option<&HashMap<String, OnboardingRelayCapability>>,
    endpoint_failures: &[cgka_traits::TransportEndpointFailure],
) -> Vec<OnboardingFinding> {
    let mut findings = vec![
        finding(OnboardingIssue::PublicationFailed)
            .in_context(context, OnboardingCheckPurpose::EventPublication),
    ];
    let mut sorted: Vec<_> = endpoint_failures.iter().collect();
    sorted.sort_by(|a, b| a.endpoint.0.cmp(&b.endpoint.0));
    for failure in sorted {
        let declared_capability = capabilities
            .and_then(|caps| caps.get(&canonical_relay(&failure.endpoint.0)).copied())
            .unwrap_or_default();
        findings.push(OnboardingFinding {
            endpoint: Some(failure.endpoint.0.clone()),
            declared_capability,
            ..finding(publish_endpoint_failure_issue(failure))
                .in_context(context, OnboardingCheckPurpose::EventPublication)
        });
    }
    findings
}

fn set_key_package_operation_error(
    c: &mut OnboardingCheckpoint,
    external_signing: bool,
    error: &AppError,
) {
    if let AppError::Account(marmot_session::AccountError::KeyPackage(kp)) = error
        && !kp.endpoint_failures.is_empty()
    {
        let capabilities = c.records[OnboardingStep::Relays.index()]
            .as_ref()
            .map(|event| declared_capabilities(event, OnboardingStep::Relays));
        let findings = publish_failure_findings(
            OnboardingFindingContext::DeclaredRoute,
            capabilities.as_ref(),
            &kp.endpoint_failures,
        );
        c.set(
            OnboardingStep::KeyPackage,
            OnboardingStatus::RetryableFailure,
            findings,
        );
        return;
    }
    if external_signing && is_onboarding_signer_unavailable(error) {
        let unavailable = AppError::ExternalSignerUnavailable(c.snapshot.account_id_hex.clone());
        set_operation_error(c, OnboardingStep::KeyPackage, &unavailable);
        return;
    }
    set_operation_error(c, OnboardingStep::KeyPackage, error);
}

fn retryable_inspection_error(error: &transport_nostr::DirectoryInspectionError) -> bool {
    use transport_nostr::DirectoryInspectionError::*;
    match error {
        Partial { cause, .. } => retryable_inspection_error(cause),
        RateLimited | Incomplete | LocalBusy | Unreachable | TimedOut => true,
        AuthenticationRequired
        | AuthenticationTimedOut
        | AuthenticationSignerFailed
        | AuthenticationRejected
        | PaymentRequired
        | Restricted
        | InvalidRequest => false,
        // Only relay health's inbox check produces these.
        Unexplained | AuthenticationRateLimited | AuthenticationUnconfirmed => false,
    }
}

enum StepCheckOutcome {
    Checked {
        status: OnboardingStatus,
        findings: Vec<OnboardingFinding>,
        event: Option<NostrTransportEvent>,
    },
    CreateMissingInbox(auto_inbox::AutoInboxCandidate),
}

impl StepCheckOutcome {
    fn incomplete_lookup(
        failures: Vec<OnboardingFinding>,
        future_findings: Vec<OnboardingFinding>,
        event: Option<NostrTransportEvent>,
    ) -> Self {
        let mut findings = if failures.is_empty() {
            vec![finding(OnboardingIssue::Unreachable).in_context(
                OnboardingFindingContext::RecordDiscovery,
                OnboardingCheckPurpose::RecordLookup,
            )]
        } else {
            failures
        };
        findings.extend(future_findings);
        Self::Checked {
            status: OnboardingStatus::RetryableFailure,
            findings,
            event,
        }
    }
}

impl AccountSetup<'_> {
    /// Classify, normalize, deduplicate, and apply the `MAX_RELAYS` non-indexer
    /// cap to inspection candidates in one place so dialing, EOSE reuse, and
    /// long-list repair previews agree.
    fn select_inspection_endpoints(
        &self,
        endpoints: Vec<String>,
    ) -> (Vec<String>, Vec<OnboardingFinding>) {
        let classifications = self
            .app()
            .inner
            .relay_plane
            .classify_relay_endpoints(endpoints);
        let mut selected = Vec::new();
        let mut failures = Vec::new();
        let mut seen = HashSet::new();
        // Public indexers are dialed on top of the cap, so they never take a
        // host or declared relay's slot and are never dropped themselves.
        let indexers = self.app().discovery_indexer_keys();
        let mut capped = 0;
        for c in classifications {
            // Retain Tor declarations, but never send them to the direct dialer.
            if is_onion_relay(&c.endpoint) {
                continue;
            }
            let issue = match c.policy {
                RelayEndpointPolicy::Allowed => None,
                RelayEndpointPolicy::Retired => Some(OnboardingIssue::RetiredRelay),
                RelayEndpointPolicy::Unsafe => Some(OnboardingIssue::UnsafeRelay),
                RelayEndpointPolicy::Invalid => Some(OnboardingIssue::InvalidRelay),
            };
            if let Some(issue) = issue {
                failures.push(OnboardingFinding {
                    endpoint: Some(c.endpoint),
                    ..finding(issue)
                });
                continue;
            }
            let endpoint = c.normalized_endpoint.unwrap_or(c.endpoint);
            let Ok(url) = nostr::prelude::RelayUrl::parse(&endpoint) else {
                failures.push(OnboardingFinding {
                    endpoint: Some(endpoint),
                    ..finding(OnboardingIssue::InvalidRelay)
                });
                continue;
            };
            if !seen.insert(url) {
                continue;
            }
            if !indexers.contains(&canonical_relay(&endpoint)) {
                capped += 1;
                if capped > MAX_RELAYS {
                    if capped == MAX_RELAYS + 1 {
                        failures.push(finding(OnboardingIssue::TooManyRelays));
                    }
                    continue;
                }
            }
            selected.push(endpoint);
        }
        (selected, failures)
    }

    async fn inspect_onboarding_relays(
        &self,
        account_id: &str,
        kind: u64,
        endpoints: Vec<String>,
    ) -> OnboardingInspection {
        self.inspect_onboarding_relays_reusing(account_id, kind, endpoints, None)
            .await
    }

    async fn inspect_onboarding_relays_reusing(
        &self,
        account_id: &str,
        kind: u64,
        endpoints: Vec<String>,
        reuse_completed: Option<&HashMap<String, CompletedInspectionSource>>,
    ) -> OnboardingInspection {
        let local_signer = self
            .records()
            .resolve(account_id)
            .ok()
            .filter(|account| account.local_signing)
            .and_then(|account| self.app().account_signer_for_summary(&account).ok());
        self.inspect_onboarding_relays_with_signer(
            account_id,
            kind,
            endpoints,
            local_signer,
            reuse_completed,
        )
        .await
    }

    async fn inspect_onboarding_inbox(
        &self,
        account_id: &str,
        declaration: InboxAuthDeclaration,
        endpoints: Vec<String>,
        probe: &mut Option<InboxAuthProbe>,
    ) -> OnboardingInspection {
        let mut inspection = self
            .inspect_onboarding_relays(account_id, 1059, endpoints)
            .await;
        if !inspection.completed.is_empty()
            || probe
                .as_ref()
                .is_some_and(|previous| previous.declaration != declaration)
        {
            *probe = None;
        }
        if !inspection.completed.is_empty() {
            return inspection;
        }
        let Ok(account) = self.records().resolve(account_id) else {
            return inspection;
        };
        if account.local_signing || !account.external_signing {
            return inspection;
        }
        let previous = probe.as_ref();
        // Try one authenticated route per check. A signer pause keeps its
        // route while eligible. After a relay failure Retry tries the next one.
        let Some((index, endpoint)) = inspection
            .failures
            .iter()
            .enumerate()
            .filter(|(_, failure)| failure.issue == OnboardingIssue::AuthenticationRequired)
            .filter_map(|(index, failure)| Some((index, failure.endpoint.as_deref()?)))
            .min_by_key(|&(_, endpoint)| {
                let after_preferred = previous.is_some_and(|previous| {
                    if previous.try_next {
                        endpoint <= previous.endpoint.as_str()
                    } else {
                        endpoint != previous.endpoint.as_str()
                    }
                });
                (after_preferred, endpoint)
            })
        else {
            return inspection;
        };
        let mut selected = InboxAuthProbe {
            declaration,
            endpoint: endpoint.to_owned(),
            try_next: false,
        };
        let Ok(signer) = self.app().account_signer_for_summary(&account) else {
            inspection.failures[index] = OnboardingFinding {
                endpoint: Some(selected.endpoint.clone()),
                ..finding(OnboardingIssue::SignerUnavailable)
            };
            *probe = Some(selected);
            return inspection;
        };
        inspection.failures.swap_remove(index);
        let signed = self
            .inspect_onboarding_relays_with_signer(
                account_id,
                1059,
                vec![selected.endpoint.clone()],
                Some(signer),
                None,
            )
            .await;
        selected.try_next = !signed
            .failures
            .iter()
            .any(|failure| failure.issue == OnboardingIssue::SignerUnavailable);
        *probe = signed.completed.is_empty().then_some(selected);
        inspection.failures.extend(signed.failures);
        inspection.completed.extend(signed.completed);
        inspection
    }

    async fn inspect_onboarding_relays_with_signer(
        &self,
        account_id: &str,
        kind: u64,
        endpoints: Vec<String>,
        account_signer: Option<crate::external_signer::AccountSigner>,
        reuse_completed: Option<&HashMap<String, CompletedInspectionSource>>,
    ) -> OnboardingInspection {
        let external_signer = matches!(
            account_signer,
            Some(crate::external_signer::AccountSigner::External(_))
        );
        // Only the local key always answers a NIP-42 challenge; see
        // `OnboardingFinding::local_key_held`.
        let local_key_held = matches!(
            account_signer,
            Some(crate::external_signer::AccountSigner::Local(_))
        );
        let signer = account_signer.map(|signer| signer.as_nostr_signer());
        let retry_transient = matches!(kind, 10002 | 10050);
        let (selected, mut failures) = self.select_inspection_endpoints(endpoints);
        let mut tasks = JoinSet::new();
        let mut completed = HashMap::new();
        for endpoint in selected {
            let key = canonical_relay(&endpoint);
            if let Some(answered) = reuse_completed.and_then(|prior| prior.get(&key)) {
                completed.insert(key, answered.clone());
                continue;
            }
            let plane = self.app().inner.relay_plane.clone();
            let signer = signer.clone();
            let mut query =
                DirectoryEventQuery::new(kind, vec![account_id.to_owned()], DISCOVERY_PAGE_LIMIT);
            if external_signer && kind == 1059 {
                query = query.with_external_inbox_auth();
            }
            tasks.spawn(async move {
                let deadline = tokio::time::Instant::now() + CHECK_WAIT;
                let inspect_once = |remaining: Duration| {
                    let plane = plane.clone();
                    let endpoint = endpoint.clone();
                    let query = query.clone();
                    let signer = signer.clone();
                    // Give the inner collector slightly less than `remaining` so
                    // it finishes cleanly and returns any verified prefix in
                    // `Partial { records, cause: TimedOut }` before the outer
                    // timeout guard cancels it.
                    let inner_budget = remaining
                        .saturating_sub(Duration::from_millis(100))
                        .max(Duration::from_millis(1));
                    async move {
                        match timeout(
                            remaining,
                            plane.inspect_directory_events_within(
                                TransportEndpoint(endpoint),
                                query,
                                signer,
                                Some(inner_budget),
                            ),
                        )
                        .await
                        {
                            Ok(result) => result,
                            Err(_) => Err(transport_nostr::DirectoryInspectionError::TimedOut),
                        }
                    }
                };
                let mut result = inspect_once(CHECK_WAIT).await;
                let mut prior_partial = Vec::new();
                if retry_transient
                    && !external_signer
                    && let Err(error) = &result
                    && retryable_inspection_error(error)
                {
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if remaining > TRANSIENT_RETRY_DELAY {
                        tokio::time::sleep(TRANSIENT_RETRY_DELAY).await;
                        let remaining =
                            deadline.saturating_duration_since(tokio::time::Instant::now());
                        if !remaining.is_zero() {
                            let (prior_records, _) = result.unwrap_err().into_parts();
                            prior_partial = prior_records;
                            result = inspect_once(remaining).await;
                        }
                    }
                }
                (endpoint, prior_partial, result)
            });
        }
        let mut records = Vec::new();
        let mut record_endpoints: HashMap<String, Vec<String>> = HashMap::new();
        let admit = |record: DirectoryRelayEventRecord, failures: &mut Vec<OnboardingFinding>| {
            let event = record.event;
            let valid = event.kind == kind
                && event.pubkey == account_id
                && event.to_verified_nostr_event().is_ok();
            if kind == 30443 && event.kind == kind && event.pubkey == account_id && !valid {
                failures.push(finding(OnboardingIssue::Malformed));
            }
            valid.then_some(event)
        };
        let record_source = |record_endpoints: &mut HashMap<String, Vec<String>>,
                             event_id: &str,
                             endpoint: &str| {
            let entry = record_endpoints.entry(event_id.to_owned()).or_default();
            if !entry.iter().any(|existing| existing == endpoint) {
                entry.push(endpoint.to_owned());
            }
        };
        while let Some(result) = tasks.join_next().await {
            match result {
                Ok((endpoint, prior_partial, Ok(events))) => {
                    // Partial records from an earlier failed attempt still
                    // detect newer records, but never count as completed
                    // corroboration from the retry's EOSE reply.
                    for record in prior_partial {
                        if let Some(event) = admit(record, &mut failures) {
                            record_source(&mut record_endpoints, &event.id, &endpoint);
                            records.push(event);
                        }
                    }
                    // A full bounded page may omit another installation's slot.
                    if kind == 30443
                        && events
                            .iter()
                            .filter(|r| r.event.kind == kind && r.event.pubkey == account_id)
                            .count()
                            >= DISCOVERY_PAGE_LIMIT
                    {
                        failures.push(finding(OnboardingIssue::DiscoveryIncomplete));
                    }
                    let mut event_ids = Vec::new();
                    for record in events {
                        if let Some(event) = admit(record, &mut failures) {
                            event_ids.push(event.id.clone());
                            record_source(&mut record_endpoints, &event.id, &endpoint);
                            records.push(event);
                        }
                    }
                    completed.insert(
                        canonical_relay(&endpoint),
                        CompletedInspectionSource {
                            endpoint,
                            event_ids,
                        },
                    );
                }
                Ok((endpoint, prior_partial, Err(error))) => {
                    use transport_nostr::DirectoryInspectionError::*;
                    let (partial, cause) = error.into_parts();
                    for record in prior_partial.into_iter().chain(partial) {
                        if let Some(event) = admit(record, &mut failures) {
                            record_source(&mut record_endpoints, &event.id, &endpoint);
                            records.push(event);
                        }
                    }
                    let issue = match cause {
                        AuthenticationTimedOut | AuthenticationSignerFailed if external_signer => {
                            OnboardingIssue::SignerUnavailable
                        }
                        AuthenticationTimedOut | AuthenticationSignerFailed | TimedOut => {
                            OnboardingIssue::TimedOut
                        }
                        AuthenticationRejected if external_signer => {
                            OnboardingIssue::AccessRestricted
                        }
                        AuthenticationRequired | AuthenticationRejected => {
                            OnboardingIssue::AuthenticationRequired
                        }
                        PaymentRequired => OnboardingIssue::PaymentRequired,
                        RateLimited => OnboardingIssue::RateLimited,
                        Restricted => OnboardingIssue::AccessRestricted,
                        // Only relay health's inbox check produces these.
                        Unexplained => OnboardingIssue::AccessRestricted,
                        AuthenticationRateLimited | AuthenticationUnconfirmed => {
                            OnboardingIssue::AuthenticationRequired
                        }
                        Unreachable => OnboardingIssue::Unreachable,
                        InvalidRequest => OnboardingIssue::InvalidRelay,
                        Incomplete | LocalBusy | Partial { .. } => {
                            OnboardingIssue::DiscoveryIncomplete
                        }
                    };
                    failures.push(OnboardingFinding {
                        endpoint: Some(endpoint),
                        local_key_held: local_key_held
                            && matches!(
                                issue,
                                OnboardingIssue::AuthenticationRequired
                                    | OnboardingIssue::PaymentRequired
                            ),
                        ..finding(issue)
                    });
                }
                Err(_) => failures.push(finding(OnboardingIssue::Interrupted)),
            }
        }
        records.sort_by(|a, b| b.version().cmp(&a.version()));
        records.dedup_by(|a, b| a.id == b.id);
        let failures = failures
            .into_iter()
            .map(|finding| {
                finding.in_context(
                    OnboardingFindingContext::RecordDiscovery,
                    OnboardingCheckPurpose::RecordLookup,
                )
            })
            .collect();
        OnboardingInspection {
            records,
            record_endpoints,
            failures,
            completed,
        }
    }
    /// Completed lookup sources that vouch for the account's own records: a
    /// public indexer or a relay the account declares. The host's other
    /// discovery relays are its own relays, which rarely hold an imported
    /// account's lists (see `append_public_indexers`), so they vouch only when
    /// no public indexer was searched: a host-selected or hermetic discovery
    /// set.
    fn authoritative_completed_keys<'a>(
        &self,
        c: &OnboardingCheckpoint,
        sources: &[String],
        completed: &'a HashMap<String, CompletedInspectionSource>,
    ) -> Vec<&'a String> {
        let indexers = self.app().discovery_indexer_keys();
        let indexer_searched = sources
            .iter()
            .any(|source| indexers.contains(&canonical_relay(source)));
        let declared: HashSet<String> = c.records[OnboardingStep::Relays.index()]
            .as_ref()
            .and_then(crate::relay_list_state_from_event)
            .map(|state| {
                state
                    .relays
                    .iter()
                    .map(|relay| canonical_relay(relay))
                    .collect()
            })
            .unwrap_or_default();
        let host: HashSet<String> = c
            .options
            .discovery_relays
            .iter()
            .map(|relay| canonical_relay(relay))
            .collect();
        completed
            .keys()
            .filter(|key| {
                !indexer_searched
                    || indexers.contains(*key)
                    || declared.contains(*key)
                    || !host.contains(*key)
            })
            .collect()
    }
    fn authoritative_answered(
        &self,
        c: &OnboardingCheckpoint,
        sources: &[String],
        completed: &HashMap<String, CompletedInspectionSource>,
    ) -> bool {
        !self
            .authoritative_completed_keys(c, sources, completed)
            .is_empty()
    }
    /// Resolve saved discovery relays and additional public indexers together
    /// from the current account choice, without changing the checkpoint.
    fn onboarding_discovery(
        &self,
        c: &OnboardingCheckpoint,
    ) -> (Vec<String>, Vec<TransportEndpoint>) {
        if !c.explicit_discovery
            && self
                .app()
                .account_allows_public_indexers(&c.snapshot.account_id_hex)
        {
            return (
                c.options.discovery_relays.clone(),
                self.app().discovery_indexer_relays(),
            );
        }
        (self.restricted_discovery_relays(c), Vec::new())
    }

    fn restricted_discovery_relays(&self, c: &OnboardingCheckpoint) -> Vec<String> {
        let mut selected = self
            .app()
            .without_implicit_indexers(c, c.options.discovery_relays.clone());
        if selected.is_empty() {
            selected.clone_from(&c.options.default_relays);
        }
        selected
    }
    async fn onboarding_sources(
        &self,
        c: &mut OnboardingCheckpoint,
        step: OnboardingStep,
    ) -> Vec<String> {
        let (sources, mut indexers) = self.onboarding_discovery(c);
        // KeyPackages live on the account's own relays.
        if step == OnboardingStep::SingleDevice {
            indexers.clear();
        }
        self.onboarding_sources_with(c, step, sources, &indexers)
            .await
    }
    async fn onboarding_sources_with(
        &self,
        c: &mut OnboardingCheckpoint,
        step: OnboardingStep,
        mut sources: Vec<String>,
        indexers: &[TransportEndpoint],
    ) -> Vec<String> {
        c.relay_answers.drop_expired();
        let list = if let Some(event) = &c.records[OnboardingStep::Relays.index()] {
            Some(event.clone())
        } else if step.optional() {
            let mut lookup = sources.clone();
            append_public_indexers(&mut lookup, &c.options, indexers);
            if c.relay_answers.relay_list_from(&lookup).is_none() {
                let inspection = self
                    .inspect_onboarding_relays(&c.snapshot.account_id_hex, 10002, lookup.clone())
                    .await;
                c.relay_answers.note_unanswered(&inspection);
                // A list can arrive from a relay that was then cut off.
                let answered =
                    !inspection.completed.is_empty() || inspection.newest_record().is_some();
                c.relay_answers.relay_list = answered.then(|| (lookup.clone(), inspection));
            }
            c.relay_answers
                .relay_list_from(&lookup)
                .and_then(OnboardingInspection::newest_record)
                .cloned()
        } else {
            None
        };
        if let Some(event) = list.filter(|e| e.created_at <= unix_now_seconds() + FUTURE_CLOCK_SKEW)
            && let Some(state) = crate::relay_list_state_from_event(&event)
        {
            let safe = self
                .app()
                .inner
                .relay_plane
                .retain_safe_discovered_endpoints(
                    state.relays.into_iter().map(TransportEndpoint).collect(),
                    "onboarding discovery",
                );
            for endpoint in safe {
                if !sources.contains(&endpoint.0) {
                    sources.push(endpoint.0);
                }
            }
        }
        // Indexers come after the host's discovery relays and the account's
        // declared relays, and are dialed outside the inspection cap.
        append_public_indexers(&mut sources, &c.options, indexers);
        sources
    }
    /// Whether inspecting the current NIP-65 declaration and discovery sources
    /// exceeds `MAX_RELAYS` non-indexer dialable endpoints (mdk#3727).
    fn nip65_exceeds_dial_cap(&self, c: &OnboardingCheckpoint) -> bool {
        let (mut sources, _) = self.onboarding_discovery(c);
        if let Some(event) = c.records[OnboardingStep::Relays.index()]
            .as_ref()
            .filter(|e| e.created_at <= unix_now_seconds() + FUTURE_CLOCK_SKEW)
            && let Some(state) = crate::relay_list_state_from_event(event)
        {
            for endpoint in state.relays.into_iter().chain(state.read_relays) {
                if !sources.contains(&endpoint) {
                    sources.push(endpoint);
                }
            }
        }
        self.select_inspection_endpoints(sources)
            .1
            .iter()
            .any(|f| f.issue == OnboardingIssue::TooManyRelays)
    }
    /// Inspect `sources` for one step's record, reusing what this host call
    /// already learned. A skipped relay keeps its failure, so the lookup stays
    /// incomplete. Only the optional steps skip relays: the relay list and
    /// inbox checks test every declared relay.
    async fn inspect_onboarding_step_sources(
        &self,
        c: &mut OnboardingCheckpoint,
        step: OnboardingStep,
        mut sources: Vec<String>,
    ) -> OnboardingInspection {
        if step == OnboardingStep::Relays {
            if let Some(kept) = c.relay_answers.relay_list_from(&sources).cloned() {
                if kept.failures.is_empty()
                    || (!kept.completed.is_empty() && kept.newest_record().is_some())
                {
                    return kept;
                }
                // Relays that failed get another chance to answer.
                let mut inspection = self
                    .inspect_onboarding_relays_reusing(
                        &c.snapshot.account_id_hex,
                        10002,
                        sources,
                        Some(&kept.completed),
                    )
                    .await;
                inspection.add_records(kept);
                return inspection;
            }
            c.relay_answers.relay_list = None;
        }
        let mut skipped = Vec::new();
        if step.optional() {
            sources.retain(|relay| {
                let relay = canonical_relay(relay);
                let failure = c
                    .relay_answers
                    .unanswered
                    .get(&relay)
                    .filter(|_| !c.relay_answers.accepted_write.contains(&relay));
                skipped.extend(failure.cloned());
                failure.is_none()
            });
        }
        let mut inspection = self
            .inspect_onboarding_relays(&c.snapshot.account_id_hex, step.kind(), sources)
            .await;
        if step.optional() {
            c.relay_answers.note_unanswered(&inspection);
        }
        inspection.failures.extend(skipped);
        inspection
    }
    async fn check_onboarding_step_outcome(
        &self,
        c: &mut OnboardingCheckpoint,
        step: OnboardingStep,
    ) -> Result<StepCheckOutcome, AppError> {
        let auto_inbox_enabled = step == OnboardingStep::InboxRelays
            && c.options.create_missing_inbox_list
            && !c.auto_inbox_declined
            // Too few places are asked to create a list without approval.
            && self
                .app()
                .account_allows_public_indexers(&c.snapshot.account_id_hex);
        let recommended_inbox = auto_inbox_enabled
            .then(|| self.recommended_inbox_relay(c))
            .flatten();
        let (sources, non_indexer_sources) = if auto_inbox_enabled {
            self.inbox_discovery_sources(c, recommended_inbox.as_deref())
                .await
        } else {
            (self.onboarding_sources(c, step).await, Vec::new())
        };
        let OnboardingInspection {
            records,
            record_endpoints,
            mut failures,
            completed: discovery_completed,
        } = self
            .inspect_onboarding_step_sources(c, step, sources.clone())
            .await;
        let now = unix_now_seconds();
        let max_created_at = now.saturating_add(FUTURE_CLOCK_SKEW);
        let (eligible_records, future_findings) =
            partition_future_records(records, &record_endpoints, now);
        if step == OnboardingStep::InboxRelays && !future_findings.is_empty() {
            // A verified signed kind-10050 was observed even though it is
            // future-dated. Preserve that evidence so automatic inbox creation
            // never publishes over an existing signed declaration (mdk#3775).
            c.seen_signed_inbox_list = true;
            if c.options.create_missing_inbox_list {
                c.discard_unsent_auto_inbox();
                if c.snapshot
                    .created_inbox_list
                    .as_ref()
                    .is_some_and(|created| {
                        eligible_records
                            .first()
                            .is_none_or(|event| event.id != created.event_id)
                    })
                {
                    c.snapshot.created_inbox_list = None;
                }
                self.save_onboarding(c)?;
            }
        }
        let lookup_incomplete = discovery_completed.is_empty() || !failures.is_empty();
        // Never let an incomplete lookup overwrite a newer checkpointed relay
        // list with an older copy or `None`.
        let prior_relay_record = c.records[step.index()].as_ref().filter(|event| {
            step.relay() && lookup_incomplete && event.created_at <= max_created_at
        });
        let found = eligible_records.into_iter().next();
        let event = match (found, prior_relay_record) {
            (None, Some(prior)) if discovery_completed.is_empty() => {
                return Ok(StepCheckOutcome::incomplete_lookup(
                    failures,
                    future_findings,
                    Some(prior.clone()),
                ));
            }
            (None, Some(prior)) => Some(prior.clone()),
            (Some(found), Some(prior)) if prior.version() > found.version() => Some(prior.clone()),
            (found, _) => found,
        };
        let Some(event) = event else {
            if lookup_incomplete {
                if !failures.is_empty()
                    && self.authoritative_answered(c, &sources, &discovery_completed)
                {
                    // Absent where it answered, unknown where it failed.
                    failures.insert(
                        0,
                        finding(OnboardingIssue::DiscoveryIncomplete).in_context(
                            OnboardingFindingContext::RecordDiscovery,
                            OnboardingCheckPurpose::RecordLookup,
                        ),
                    );
                }
                return Ok(StepCheckOutcome::incomplete_lookup(
                    failures,
                    future_findings,
                    None,
                ));
            }
            if let Some(recommended) = recommended_inbox
                && !c.seen_signed_inbox_list
                && c.records[OnboardingStep::InboxRelays.index()].is_none()
                && !self.has_cached_inbox_list(&c.snapshot.account_id_hex)
                && auto_inbox::auto_inbox_discovery_complete(
                    &sources,
                    &discovery_completed,
                    &recommended,
                )
            {
                let targets = self.checked_auto_inbox_targets(
                    non_indexer_sources,
                    &recommended,
                    &discovery_completed,
                );
                if !targets.is_empty() {
                    return Ok(StepCheckOutcome::CreateMissingInbox(
                        auto_inbox::AutoInboxCandidate {
                            relays: vec![recommended],
                            targets,
                        },
                    ));
                }
            }
            let mut findings = vec![missing_record_finding()];
            findings.extend(future_findings);
            return Ok(StepCheckOutcome::Checked {
                status: OnboardingStatus::NeedsInput,
                findings,
                event: None,
            });
        };
        if step == OnboardingStep::InboxRelays
            && let Some(effective_inbox) =
                self.cached_effective_inbox_supersedes(&c.snapshot.account_id_hex, &event)?
        {
            if c.options.create_missing_inbox_list {
                c.seen_signed_inbox_list = true;
                c.discard_unsent_auto_inbox();
                c.snapshot.created_inbox_list = None;
                self.save_onboarding(c)?;
            }
            let (status, findings) = self
                .evaluate_cached_inbox_routes(
                    c,
                    effective_inbox,
                    failures,
                    future_findings,
                    Some(&discovery_completed),
                )
                .await;
            return Ok(StepCheckOutcome::Checked {
                status,
                findings,
                event: None,
            });
        }
        if step == OnboardingStep::InboxRelays && c.options.create_missing_inbox_list {
            // Persist discovery evidence before awaiting the kind-1059 route
            // check so cancellation or restart during verification can never
            // treat this account as missing a kind-10050 and auto-create one.
            c.seen_signed_inbox_list = true;
            c.records[OnboardingStep::InboxRelays.index()] = Some(event.clone());
            c.discard_unsent_auto_inbox();
            if c.snapshot
                .created_inbox_list
                .as_ref()
                .is_some_and(|created| event.id != created.event_id)
            {
                c.snapshot.created_inbox_list = None;
            }
            self.save_onboarding(c)?;
        }
        let (status, findings, event) = self
            .evaluate_onboarding_record(
                c,
                step,
                event,
                failures,
                future_findings,
                Some(&discovery_completed),
            )
            .await;
        Ok(StepCheckOutcome::Checked {
            status,
            findings,
            event,
        })
    }
    async fn evaluate_cached_inbox_routes(
        &self,
        c: &mut OnboardingCheckpoint,
        cached_inbox: crate::AccountRelayListState,
        failures: Vec<OnboardingFinding>,
        future_findings: Vec<OnboardingFinding>,
        discovery_completed: Option<&HashMap<String, CompletedInspectionSource>>,
    ) -> (OnboardingStatus, Vec<OnboardingFinding>) {
        let mut findings = Vec::new();
        let capabilities: HashMap<String, OnboardingRelayCapability> = cached_inbox
            .relays
            .iter()
            .map(|endpoint| (canonical_relay(endpoint), OnboardingRelayCapability::Inbox))
            .collect();
        let raw = cached_inbox.relays.clone();
        let relay_status = self
            .evaluate_onboarding_relay_routes(
                c,
                OnboardingStep::InboxRelays,
                raw,
                &capabilities,
                Some(cached_inbox),
                discovery_completed,
                &mut findings,
            )
            .await;
        let status = evaluated_onboarding_status(&findings, relay_status);
        if !failures.is_empty() {
            findings.push(finding(OnboardingIssue::DiscoveryIncomplete).in_context(
                OnboardingFindingContext::RecordDiscovery,
                OnboardingCheckPurpose::RecordLookup,
            ));
            findings.extend(failures);
        }
        findings.extend(future_findings);
        (status, findings)
    }
    #[expect(
        clippy::too_many_arguments,
        reason = "checkpoint, step and each route source are separate evaluation inputs"
    )]
    async fn evaluate_onboarding_relay_routes(
        &self,
        c: &mut OnboardingCheckpoint,
        step: OnboardingStep,
        raw: Vec<String>,
        capabilities: &HashMap<String, OnboardingRelayCapability>,
        state: Option<crate::AccountRelayListState>,
        discovery_completed: Option<&HashMap<String, CompletedInspectionSource>>,
        findings: &mut Vec<OnboardingFinding>,
    ) -> Option<OnboardingStatus> {
        let classifications = self.app().inner.relay_plane.classify_relay_endpoints(raw);
        let allowed: HashSet<String> = classifications
            .iter()
            .filter(|classified| {
                classified.policy == RelayEndpointPolicy::Allowed
                    && !is_onion_relay(&classified.endpoint)
            })
            .map(|classified| {
                canonical_relay(
                    classified
                        .normalized_endpoint
                        .as_deref()
                        .unwrap_or(&classified.endpoint),
                )
            })
            .collect();
        for classified in classifications {
            if is_onion_relay(&classified.endpoint) {
                continue;
            }
            let issue = match classified.policy {
                RelayEndpointPolicy::Allowed => continue,
                RelayEndpointPolicy::Invalid => OnboardingIssue::InvalidRelay,
                RelayEndpointPolicy::Retired => OnboardingIssue::RetiredRelay,
                RelayEndpointPolicy::Unsafe => OnboardingIssue::UnsafeRelay,
            };
            findings.push(OnboardingFinding {
                declared_capability: capabilities
                    .get(&canonical_relay(&classified.endpoint))
                    .copied()
                    .unwrap_or_default(),
                endpoint: Some(classified.endpoint),
                ..finding(issue).in_context(
                    OnboardingFindingContext::PublishedDeclaration,
                    OnboardingCheckPurpose::DeclarationValidation,
                )
            });
        }
        if let Some(state) = state {
            let has_read_route = step == OnboardingStep::InboxRelays
                || state
                    .read_relays
                    .iter()
                    .any(|endpoint| allowed.contains(&canonical_relay(endpoint)));
            // NIP-65 needs an allowed outbox; a read-only route cannot satisfy it.
            let has_write_or_inbox_route = state
                .relays
                .iter()
                .any(|endpoint| allowed.contains(&canonical_relay(endpoint)));
            if !has_read_route || !has_write_or_inbox_route {
                findings.push(finding(OnboardingIssue::NoUsableRoute).in_context(
                    OnboardingFindingContext::PublishedDeclaration,
                    OnboardingCheckPurpose::DeclarationValidation,
                ));
                Some(OnboardingStatus::NeedsInput)
            } else {
                let created_at = state.created_at;
                let mut endpoints = state.relays;
                if step == OnboardingStep::Relays {
                    // A declared read route can complete the bounded check
                    // when an allowed write route is temporarily unreachable.
                    for endpoint in state.read_relays {
                        if !endpoints.contains(&endpoint) {
                            endpoints.push(endpoint);
                        }
                    }
                }
                // Policy rejections already have declaration-validation
                // findings; they are not attempted directory queries.
                endpoints.retain(|endpoint| allowed.contains(&canonical_relay(endpoint)));
                let defaults = c
                    .options
                    .defaults_for(step)
                    .iter()
                    .map(|relay| canonical_relay(relay))
                    .collect::<HashSet<_>>();
                // Keep the dial cap from hiding appended defaults behind an old long list.
                endpoints.sort_by_cached_key(|relay| !defaults.contains(&canonical_relay(relay)));
                let declared_keys: HashSet<String> = endpoints
                    .iter()
                    .map(|endpoint| canonical_relay(endpoint))
                    .collect();
                // EOSE proves an actual query completed, not merely a TCP
                // connection. The declaration supplies read/write roles;
                // one completed check on an allowed declared route proves
                // the minimum local-use capability without editing it.
                // On `Relays`, discovery already ran the exact same kind
                // 10002 query: reuse EOSE answers and skip redialing them.
                let OnboardingInspection {
                    failures: route_failures,
                    completed: route_completed,
                    ..
                } = if step == OnboardingStep::Relays {
                    self.inspect_onboarding_relays_reusing(
                        &c.snapshot.account_id_hex,
                        10002,
                        endpoints,
                        discovery_completed,
                    )
                    .await
                } else {
                    let declaration = InboxAuthDeclaration::new(created_at, &endpoints);
                    self.inspect_onboarding_inbox(
                        &c.snapshot.account_id_hex,
                        declaration,
                        endpoints,
                        &mut c.inbox_auth_probe,
                    )
                    .await
                };
                let waiting_for_signer = route_failures
                    .iter()
                    .any(|failure| failure.issue == OnboardingIssue::SignerUnavailable);
                let transport_only = !route_failures.is_empty()
                    && route_failures
                        .iter()
                        .all(|failure| is_transport_failure(failure.issue));
                findings.extend(route_failures.into_iter().map(|failure| {
                    let mut failure = failure.in_context(
                        OnboardingFindingContext::DeclaredRoute,
                        OnboardingCheckPurpose::DirectoryQuery,
                    );
                    failure.declared_capability = failure
                        .endpoint
                        .as_deref()
                        .and_then(|endpoint| capabilities.get(&canonical_relay(endpoint)))
                        .copied()
                        .unwrap_or_default();
                    failure
                }));
                // Inspection only dials allowed routes from this declaration.
                if route_completed.is_empty() && waiting_for_signer {
                    Some(OnboardingStatus::WaitingForSigner)
                } else if route_completed.is_empty() {
                    // When every declared route fails with transport errors
                    // alone, verify whether a source that just answered
                    // discovery is still reachable before offering to rewrite
                    // the user's relay list (mdk#3728).
                    let connectivity_lost = if transport_only
                        && let Some(probe_endpoint) =
                            connectivity_recheck_source(discovery_completed, &declared_keys)
                    {
                        let recheck = self
                            .inspect_onboarding_relays(
                                &c.snapshot.account_id_hex,
                                step.kind(),
                                vec![probe_endpoint],
                            )
                            .await;
                        recheck.completed.is_empty()
                            && (recheck.failures.is_empty()
                                || recheck.failures.iter().all(|failure| {
                                    is_transport_failure(failure.issue)
                                        || failure.issue == OnboardingIssue::Interrupted
                                }))
                    } else {
                        false
                    };
                    if !connectivity_lost {
                        let mut failure = finding(OnboardingIssue::NoUsableRoute).in_context(
                            OnboardingFindingContext::DeclaredRoute,
                            OnboardingCheckPurpose::DirectoryQuery,
                        );
                        failure.outcome = OnboardingCheckOutcome::Unknown;
                        findings.push(failure);
                    }
                    Some(OnboardingStatus::RetryableFailure)
                } else {
                    // The declared role is not the checked capability: EOSE
                    // proves a read query, never acceptance of a future write.
                    let mut completed: Vec<_> = route_completed.into_iter().collect();
                    completed.sort_unstable_by(|a, b| a.0.cmp(&b.0));
                    findings.extend(
                        completed
                            .into_iter()
                            .map(|(key, source)| OnboardingFinding {
                                declared_capability: capabilities
                                    .get(&key)
                                    .copied()
                                    .unwrap_or_default(),
                                endpoint: Some(source.endpoint),
                                ..finding(OnboardingIssue::InspectionCompleted).in_context(
                                    OnboardingFindingContext::DeclaredRoute,
                                    OnboardingCheckPurpose::DirectoryQuery,
                                )
                            }),
                    );
                    Some(OnboardingStatus::Passed)
                }
            }
        } else {
            findings.push(finding(OnboardingIssue::Malformed).in_context(
                OnboardingFindingContext::PublishedDeclaration,
                OnboardingCheckPurpose::DeclarationValidation,
            ));
            Some(OnboardingStatus::NeedsInput)
        }
    }
    async fn evaluate_onboarding_record(
        &self,
        c: &mut OnboardingCheckpoint,
        step: OnboardingStep,
        event: NostrTransportEvent,
        failures: Vec<OnboardingFinding>,
        future_findings: Vec<OnboardingFinding>,
        discovery_completed: Option<&HashMap<String, CompletedInspectionSource>>,
    ) -> (
        OnboardingStatus,
        Vec<OnboardingFinding>,
        Option<NostrTransportEvent>,
    ) {
        if event.created_at > unix_now_seconds().saturating_add(FUTURE_CLOCK_SKEW) {
            let mut findings = vec![finding(OnboardingIssue::FutureDated).in_context(
                OnboardingFindingContext::PublishedDeclaration,
                OnboardingCheckPurpose::DeclarationValidation,
            )];
            findings.extend(future_findings);
            return (OnboardingStatus::RetryableFailure, findings, Some(event));
        }
        let mut findings: Vec<_> = validate_onboarding_record(&event)
            .into_iter()
            .map(|finding| {
                finding.in_context(
                    OnboardingFindingContext::PublishedDeclaration,
                    OnboardingCheckPurpose::DeclarationValidation,
                )
            })
            .collect();
        let mut relay_status = None;
        if step.relay() {
            let capabilities = declared_capabilities(&event, step);
            let name = if step == OnboardingStep::Relays {
                "r"
            } else {
                "relay"
            };
            let raw = event
                .tags
                .iter()
                .filter(|t| t.first().is_some_and(|v| v == name))
                .filter_map(|t| t.get(1).cloned())
                .collect();
            let state = crate::relay_list_state_from_event(&event);
            relay_status = self
                .evaluate_onboarding_relay_routes(
                    c,
                    step,
                    raw,
                    &capabilities,
                    state,
                    discovery_completed,
                    &mut findings,
                )
                .await;
        }
        let status = evaluated_onboarding_status(&findings, relay_status);
        if !failures.is_empty() {
            findings.push(finding(OnboardingIssue::DiscoveryIncomplete).in_context(
                OnboardingFindingContext::RecordDiscovery,
                OnboardingCheckPurpose::RecordLookup,
            ));
            findings.extend(failures);
        }
        findings.extend(future_findings);
        (status, findings, Some(event))
    }
    /// Prepare a relay replacement without signing or publishing it. Passing
    /// None appends the recommended defaults to the observed list, preserving
    /// existing tags and read/write roles, independently of local dial policy.
    /// An explicit selection edits known endpoint roles while preserving retained
    /// tags verbatim (including duplicates, order and extension fields), unrelated
    /// tags and event content. The typed preview is inert until approved; an
    /// unchanged selection produces a manual-review preview without approval.
    /// For inbox lists use read_relays; write_relays must be empty.
    pub async fn propose_onboarding_relays(
        &self,
        account_ref: &str,
        step: OnboardingStep,
        selection: Option<(Vec<String>, Vec<String>)>,
    ) -> Result<OnboardingSnapshot, AppError> {
        let (_locked, mut c) = self.lock_onboarding_checkpoint(account_ref).await?;
        let status = c.snapshot.steps[step.index()].status;
        let replacing_refused_repair = c.approved
            && status == OnboardingStatus::RetryableFailure
            && c.repair_may_have_published == Some(false)
            && c.snapshot
                .proposal
                .as_ref()
                .is_some_and(|proposal| proposal.step == step);
        let replacing_refused_auto_inbox = step == OnboardingStep::InboxRelays
            && c.auto_inbox
                .as_ref()
                .is_some_and(|pending| pending.unexposed_sending_refusal(status));
        if (c.approved && !replacing_refused_repair)
            || (c.auto_inbox.is_some() && !replacing_refused_auto_inbox)
            || (!c.relay_step_editable(step)
                && !replacing_refused_repair
                && !replacing_refused_auto_inbox)
            || (selection.is_none()
                && (replacing_refused_repair
                    || replacing_refused_auto_inbox
                    || (status != OnboardingStatus::NeedsInput
                        && !c.recommended_relays_apply(step, status))))
        {
            return Err(onboarding_error());
        }
        let append_relays = selection.is_none();
        let manual_relay_edit = selection.is_some();
        let (read_relays, write_relays) = if let Some(selection) = selection {
            selection
        } else {
            let mut reads = Vec::new();
            let mut writes = Vec::new();
            if let Some(event) = &c.records[step.index()] {
                let state =
                    crate::relay_list_state_from_event(event).ok_or_else(onboarding_error)?;
                if step == OnboardingStep::Relays {
                    reads = state.read_relays;
                    writes = state.write_relays;
                } else {
                    reads = state.relays;
                }
            }
            // Use one spelling per endpoint across both roles, preserving the
            // first observed spelling and the union of its capabilities.
            let mut known = HashMap::new();
            for relays in [&mut reads, &mut writes] {
                let mut seen = HashSet::new();
                for relay in relays.iter_mut() {
                    let url = canonical_relay(relay);
                    *relay = known.entry(url).or_insert_with(|| relay.clone()).clone();
                }
                relays.retain(|relay| seen.insert(relay.clone()));
            }
            let inherited = c.records[step.index()]
                .as_ref()
                .map(raw_relay_keys)
                .unwrap_or_default();
            for relay in c.options.defaults_for(step) {
                let url = canonical_relay(relay);
                if inherited.contains(&url) || known.contains_key(&url) {
                    continue;
                }
                known.insert(url, relay.clone());
                reads.push(relay.clone());
                if step == OnboardingStep::Relays {
                    writes.push(relay.clone());
                }
            }
            (reads, writes)
        };
        self.validate_onboarding_relay_selection(step, &read_relays, &write_relays, append_relays)?;
        let prior_inconclusive = replacing_refused_repair
            && c.snapshot
                .proposal
                .as_ref()
                .is_some_and(|proposal| proposal.inconclusive);
        if replacing_refused_repair {
            c.approved = false;
            c.signed_repair = None;
            c.repair_may_have_published = None;
        }
        if replacing_refused_auto_inbox {
            c.auto_inbox = None;
            c.auto_inbox_declined = true;
        }
        c.append_relays = append_relays;
        c.manual_relay_edit = manual_relay_edit;
        let relay_repair = c.manual_relay_edit.then(|| {
            relay_edits::manual_relay_edit(
                step,
                c.records[step.index()].as_ref(),
                &read_relays,
                &write_relays,
            )
        });
        let manual_review = relay_repair
            .as_ref()
            .is_some_and(|repair| repair.mode == OnboardingRelayRepairMode::ManualReview);
        let inconclusive =
            prior_inconclusive || check_inconclusive(&c.snapshot.steps[step.index()].findings);
        c.snapshot.proposal = Some(OnboardingRepairProposal {
            step,
            revision: c
                .snapshot
                .revision
                .checked_add(1)
                .ok_or_else(onboarding_error)?,
            previous_event_id: c.records[step.index()].as_ref().map(|e| e.id.clone()),
            read_relays,
            write_relays,
            profile: None,
            follows: None,
            relay_repair,
            inconclusive,
            unusable_routes: BTreeMap::new(),
        });
        c.snapshot.steps[step.index()].actions = if manual_review {
            vec![OnboardingAction::EditRelays, OnboardingAction::CancelRepair]
        } else {
            vec![
                OnboardingAction::ApproveRepair,
                OnboardingAction::CancelRepair,
            ]
        };
        self.save_onboarding(&mut c)?;
        Ok(c.snapshot)
    }
    fn validate_onboarding_relay_selection(
        &self,
        step: OnboardingStep,
        read_relays: &[String],
        write_relays: &[String],
        append_relays: bool,
    ) -> Result<(), AppError> {
        if !step.relay() {
            return Err(onboarding_error());
        }
        let all = read_relays
            .iter()
            .chain(write_relays)
            .cloned()
            .collect::<Vec<_>>();
        let invalid_selection = !append_relays
            && (all.iter().collect::<HashSet<_>>().len() > MAX_RELAYS
                || all
                    .iter()
                    .any(|relay| nostr::prelude::RelayUrl::parse(relay).is_err())
                || self
                    .app()
                    .inner
                    .relay_plane
                    .classify_relay_endpoints(all.clone())
                    .iter()
                    .any(|v| v.policy != RelayEndpointPolicy::Allowed));
        let invalid_roles = (step == OnboardingStep::Relays && write_relays.is_empty())
            || (step == OnboardingStep::InboxRelays && !write_relays.is_empty());
        let routes = if step == OnboardingStep::Relays {
            write_relays
        } else {
            read_relays
        };
        let has_route = self
            .app()
            .inner
            .relay_plane
            .classify_relay_endpoints(routes.to_vec())
            .iter()
            .any(|v| v.policy == RelayEndpointPolicy::Allowed);
        if all.is_empty() || invalid_selection || invalid_roles || !has_route {
            return Err(onboarding_error());
        }
        Ok(())
    }
    pub async fn propose_onboarding_profile(
        &self,
        account_ref: &str,
        profile: UserProfileMetadata,
    ) -> Result<OnboardingSnapshot, AppError> {
        self.propose_onboarding_optional(account_ref, Some(profile), None)
            .await
    }
    pub async fn propose_onboarding_follows(
        &self,
        account_ref: &str,
        follows: Vec<String>,
    ) -> Result<OnboardingSnapshot, AppError> {
        if follows.len() > MAX_FOLLOWS
            || follows
                .iter()
                .any(|key| key.len() != 64 || PublicKey::from_hex(key).is_err())
        {
            return Err(onboarding_error());
        }
        self.propose_onboarding_optional(account_ref, None, Some(follows))
            .await
    }
    async fn propose_onboarding_optional(
        &self,
        account_ref: &str,
        profile: Option<UserProfileMetadata>,
        follows: Option<Vec<String>>,
    ) -> Result<OnboardingSnapshot, AppError> {
        let (_locked, mut c) = self.lock_onboarding_checkpoint(account_ref).await?;
        let step = if profile.is_some() {
            OnboardingStep::Profile
        } else {
            OnboardingStep::Follows
        };
        if c.approved
            || c.auto_inbox.is_some()
            || c.snapshot.steps[step.index()].status != OnboardingStatus::NeedsInput
        {
            return Err(onboarding_error());
        }
        c.manual_relay_edit = false;
        c.snapshot.proposal = Some(OnboardingRepairProposal {
            step,
            revision: c
                .snapshot
                .revision
                .checked_add(1)
                .ok_or_else(onboarding_error)?,
            previous_event_id: c.records[step.index()].as_ref().map(|e| e.id.clone()),
            read_relays: Vec::new(),
            write_relays: Vec::new(),
            profile,
            follows,
            relay_repair: None,
            inconclusive: false,
            unusable_routes: BTreeMap::new(),
        });
        c.snapshot.steps[step.index()].actions = vec![
            OnboardingAction::ApproveRepair,
            OnboardingAction::CancelRepair,
        ];
        self.save_onboarding(&mut c)?;
        Ok(c.snapshot)
    }
    pub async fn cancel_onboarding_repair(
        &self,
        account_ref: &str,
    ) -> Result<OnboardingSnapshot, AppError> {
        let (_locked, mut c) = self.lock_onboarding_checkpoint(account_ref).await?;
        if c.snapshot.proposal.is_none() {
            let status = c.snapshot.steps[OnboardingStep::InboxRelays.index()].status;
            if c.auto_inbox
                .as_ref()
                .is_some_and(|pending| pending.unexposed_sending_refusal(status))
            {
                c.auto_inbox = None;
                c.auto_inbox_declined = true;
                let findings = c.snapshot.steps[OnboardingStep::InboxRelays.index()]
                    .findings
                    .clone();
                c.set(OnboardingStep::InboxRelays, status, findings);
                self.save_onboarding(&mut c)?;
                return Ok(c.snapshot);
            }
            return Err(onboarding_error());
        }
        let step = c
            .snapshot
            .proposal
            .as_ref()
            .ok_or_else(onboarding_error)?
            .step;
        if c.approved
            && (c.repair_may_have_published != Some(false)
                || c.snapshot.steps[step.index()].status != OnboardingStatus::RetryableFailure)
        {
            return Err(onboarding_error());
        }
        let proposal = c.snapshot.proposal.take().ok_or_else(onboarding_error)?;
        c.approved = false;
        c.signed_repair = None;
        c.repair_may_have_published = None;
        c.append_relays = false;
        c.manual_relay_edit = false;
        // A relay proposal changes actions, not the retained inspection result,
        // which may be an inconclusive failure. Profile and follow proposals
        // keep their existing cancellation contract.
        let status = if proposal.step.relay() {
            c.snapshot.steps[proposal.step.index()].status
        } else {
            OnboardingStatus::NeedsInput
        };
        let findings = c.snapshot.steps[proposal.step.index()].findings.clone();
        c.set(proposal.step, status, findings);
        self.save_onboarding(&mut c)?;
        Ok(c.snapshot)
    }
    pub async fn approve_onboarding_repair(
        &self,
        account_ref: &str,
        revision: u64,
    ) -> Result<OnboardingSnapshot, AppError> {
        self.approve_onboarding_repair_scoped(account_ref, revision, None)
            .await
    }

    /// Approve a displayed repair in a recovered attempt. Stale epochs fail
    /// even when their numeric revision happens to match the fresh proposal.
    pub async fn approve_onboarding_repair_in_epoch(
        &self,
        account_ref: &str,
        revision: u64,
        recovery_epoch: &str,
    ) -> Result<OnboardingSnapshot, AppError> {
        self.approve_onboarding_repair_scoped(account_ref, revision, Some(recovery_epoch))
            .await
    }

    async fn approve_onboarding_repair_scoped(
        &self,
        account_ref: &str,
        revision: u64,
        recovery_epoch: Option<&str>,
    ) -> Result<OnboardingSnapshot, AppError> {
        let (locked, mut c) = self.lock_onboarding_checkpoint(account_ref).await?;
        if c.snapshot.recovery_epoch.as_deref() != recovery_epoch {
            return Err(onboarding_error());
        }
        let proposal = c.snapshot.proposal.clone().ok_or_else(onboarding_error)?;
        if c.approved || c.snapshot.revision != revision || proposal.revision != revision {
            return Err(onboarding_error());
        }
        self.validate_typed_onboarding_repair(&c, &proposal)?;
        let sources = self
            .await_while_onboarding_live(
                &locked.account_id,
                locked.attempt,
                self.onboarding_sources(&mut c, proposal.step),
            )
            .await?;
        self.require_live_onboarding_attempt(&c)?;
        let OnboardingInspection {
            records,
            record_endpoints,
            failures,
            completed,
        } = self
            .await_while_onboarding_live(
                &locked.account_id,
                locked.attempt,
                self.inspect_onboarding_relays(
                    &c.snapshot.account_id_hex,
                    proposal.step.kind(),
                    sources.clone(),
                ),
            )
            .await?;
        self.require_live_onboarding_attempt(&c)?;
        let (records, future_findings) =
            partition_future_records(records, &record_endpoints, unix_now_seconds());
        if proposal.step == OnboardingStep::InboxRelays && !future_findings.is_empty() {
            c.seen_signed_inbox_list = true;
        }
        // Every source, including declared relays and public indexers, must
        // finish: a timeout may hide a newer record even if another source answers.
        let complete = !completed.is_empty()
            && sources
                .iter()
                .all(|endpoint| completed.contains_key(&canonical_relay(endpoint)))
            && !(records.is_empty() && !failures.is_empty());
        // Unless the user approves a proposal displayed as inconclusive. Then a
        // completed source that vouches for the account's records must itself
        // corroborate the proposal's basis (never combining a partial relay's
        // event with a separate authoritative empty EOSE), and the proposal's
        // record must still be the newest any answering source holds; a record
        // only an unanswered source holds is the accepted risk.
        let auth_keys = self.authoritative_completed_keys(&c, &sources, &completed);
        let authoritative = !auth_keys.is_empty();
        let completed_corroborates_basis = match proposal.previous_event_id.as_ref() {
            Some(expected_id) => completed
                .values()
                .any(|source| source.event_ids.contains(expected_id)),
            None => !completed.is_empty() && records.is_empty(),
        };
        let authoritative_corroborates_basis = match proposal.previous_event_id.as_ref() {
            Some(expected_id) => auth_keys.iter().any(|key| {
                completed
                    .get(*key)
                    .is_some_and(|source| source.event_ids.contains(expected_id))
            }),
            None => authoritative && records.is_empty(),
        };
        let accepted_risk = !complete && proposal.inconclusive && authoritative_corroborates_basis;
        let basis_newest = records.first().map(|e| &e.id) == proposal.previous_event_id.as_ref();
        // Past a failed source, only a record that replaces the proposal's own
        // counts as a change; an older copy must not displace it.
        let basis = c.records[proposal.step.index()]
            .as_ref()
            .filter(|event| Some(&event.id) == proposal.previous_event_id.as_ref());
        let newer_seen = records
            .first()
            .is_some_and(|event| basis.is_none_or(|basis| event.version() > basis.version()));
        // When a complete check's relay proposal hits a partial source failure
        // during Save while a completed authoritative source still corroborates
        // that the basis is newest, renew the proposal in place as `inconclusive`
        // under a fresh revision instead of wiping it; nothing is signed without
        // explicit confirmation of the inconclusive warning (mdk#3722).
        let renew_inconclusive = !complete
            && !proposal.inconclusive
            && authoritative_corroborates_basis
            && basis_newest
            && proposal.step.relay();
        if !basis_newest && (complete || (authoritative && newer_seen)) {
            c.records[proposal.step.index()] = records.first().cloned();
            c.snapshot.proposal = None;
            c.set(
                proposal.step,
                OnboardingStatus::RetryableFailure,
                vec![finding(OnboardingIssue::RecordChanged).at_repair_approval()],
            );
        } else if renew_inconclusive {
            let next_revision = c
                .snapshot
                .revision
                .checked_add(1)
                .ok_or_else(onboarding_error)?;
            let failures = if failures.is_empty() {
                vec![finding(OnboardingIssue::DiscoveryIncomplete)]
            } else {
                failures
            };
            let step = proposal.step;
            c.set(
                step,
                OnboardingStatus::RetryableFailure,
                failures
                    .into_iter()
                    .map(OnboardingFinding::at_repair_approval)
                    .collect(),
            );
            let mut renewed = proposal;
            renewed.inconclusive = true;
            renewed.revision = next_revision;
            c.snapshot.proposal = Some(renewed);
            c.snapshot.steps[step.index()].actions = vec![
                OnboardingAction::ApproveRepair,
                OnboardingAction::CancelRepair,
            ];
        } else if (complete && !completed_corroborates_basis)
            || (!complete && !(accepted_risk && basis_newest))
        {
            let failures = if failures.is_empty() {
                vec![finding(OnboardingIssue::DiscoveryIncomplete)]
            } else {
                failures
            };
            c.set(
                proposal.step,
                OnboardingStatus::RetryableFailure,
                failures
                    .into_iter()
                    .map(OnboardingFinding::at_repair_approval)
                    .collect(),
            );
            c.snapshot.proposal = None;
        } else {
            c.approved = true;
            c.repair_may_have_published = None;
            c.repair_accepted_endpoints = None;
            // The sources this approval went past stay visible.
            c.set(
                proposal.step,
                OnboardingStatus::Checking,
                failures
                    .into_iter()
                    .map(OnboardingFinding::at_repair_approval)
                    .collect(),
            );
            // All route-dependent checks must be repeated after publication.
            c.set(
                OnboardingStep::KeyPackage,
                OnboardingStatus::Pending,
                Vec::new(),
            );
        }
        self.save_onboarding(&mut c)?;
        if c.approved {
            self.run_onboarding_locked(&mut c).await?;
        }
        Ok(c.snapshot)
    }
    // Validate persisted approved previews again before their first signature, including after restart.
    fn validate_typed_onboarding_repair(
        &self,
        c: &OnboardingCheckpoint,
        proposal: &OnboardingRepairProposal,
    ) -> Result<(), AppError> {
        if c.manual_relay_edit && (c.append_relays || proposal.relay_repair.is_none()) {
            return Err(onboarding_error());
        }
        if let Some(repair) = &proposal.relay_repair {
            if c.manual_relay_edit {
                self.validate_onboarding_relay_selection(
                    proposal.step,
                    &proposal.read_relays,
                    &proposal.write_relays,
                    false,
                )?;
                let expected = relay_edits::manual_relay_edit(
                    proposal.step,
                    c.records[proposal.step.index()].as_ref(),
                    &proposal.read_relays,
                    &proposal.write_relays,
                );
                if expected.mode == OnboardingRelayRepairMode::ManualReview
                    || *repair != expected
                    || repair.original_event_id != proposal.previous_event_id
                {
                    return Err(onboarding_error());
                }
                return Ok(());
            }
            // The proposal keeps the evidence it was built from: approval
            // replaces the step's findings before publication validates again.
            let (expected, read_relays, write_relays) = self.minimal_relay_repair(
                proposal.step,
                c.records[proposal.step.index()].as_ref(),
                c.options.defaults_for(proposal.step),
                &proposal.unusable_routes,
                repair.mode == OnboardingRelayRepairMode::RemovalOnly,
            );
            if (repair.mode == OnboardingRelayRepairMode::RemovalOnly
                && c.snapshot.steps[proposal.step.index()]
                    .findings
                    .iter()
                    .any(|finding| finding.issue == OnboardingIssue::NoUsableRoute))
                || expected.mode == OnboardingRelayRepairMode::ManualReview
                || legacy_removal_reasons(repair, &expected) != expected
                || proposal.read_relays != read_relays
                || proposal.write_relays != write_relays
                || repair.original_event_id != proposal.previous_event_id
            {
                return Err(onboarding_error());
            }
        }
        Ok(())
    }
    #[expect(
        clippy::too_many_arguments,
        reason = "checkpoint, step and each event field are separate signing inputs"
    )]
    async fn sign_onboarding_event(
        &self,
        c: &OnboardingCheckpoint,
        step: OnboardingStep,
        account: &AccountSummary,
        signer: &Arc<dyn transport_nostr_peeler::MarmotNostrSigner>,
        tags: Vec<Vec<String>>,
        content: String,
        context: &'static str,
    ) -> Result<Result<NostrTransportEvent, AppError>, AppError> {
        let replaces = c.records[step.index()]
            .as_ref()
            .map_or(0, |event| event.created_at);
        let created_at = crate::next_version_at(unix_now_seconds(), replaces);
        let tags = tags
            .into_iter()
            .map(Tag::parse)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| onboarding_error())?;
        let mut unsigned = EventBuilder::new(Kind::from(step.kind() as u16), content)
            .tags(tags)
            .custom_created_at(Timestamp::from(created_at))
            .finalize_unsigned(
                PublicKey::parse(&account.account_id_hex)
                    .map_err(|_| AppError::InvalidPublicKey)?,
            );
        unsigned.ensure_id();
        let signed = self
            .await_while_onboarding_live(&c.snapshot.account_id_hex, c.attempt(), async {
                timeout(REPAIR_SIGN_WAIT, signer.sign_event(unsigned))
                    .await
                    .map_err(|_| {
                        AppError::ExternalSignerUnavailable(account.account_id_hex.clone())
                    })?
                    .map_err(|error| onboarding_external_signer_error(account, error, context))
            })
            .await?;
        self.require_live_onboarding_attempt(c)?;
        match signed {
            Ok(event) => {
                Ok(Ok(NostrTransportEvent::from_nostr_event(&event)
                    .map_err(|_| onboarding_error())?))
            }
            Err(error) => Ok(Err(error)),
        }
    }

    async fn publish_onboarding_event(
        &self,
        c: &OnboardingCheckpoint,
        account: &AccountSummary,
        signer: Arc<dyn transport_nostr_peeler::MarmotNostrSigner>,
        endpoints: &[TransportEndpoint],
        event: &NostrTransportEvent,
    ) -> Result<
        Option<Result<transport_nostr_adapter::NostrPublishOutcome, TransportAdapterError>>,
        AppError,
    > {
        if self.require_live_onboarding_attempt(c).is_err() {
            return Ok(None);
        }
        #[cfg(test)]
        self.await_onboarding_test_hold(&self.state.onboarding_test_holds.publication)
            .await;
        if self.require_live_under_state_lock(c).is_err() {
            return Ok(None);
        }
        let outcome = self
            .await_while_onboarding_live(
                &c.snapshot.account_id_hex,
                c.attempt(),
                self.app()
                    .publish_replaceable_event(account, signer, endpoints, event),
            )
            .await;
        let Ok(outcome) = outcome else {
            return Ok(None);
        };
        if self.require_live_onboarding_attempt(c).is_err() {
            return Ok(None);
        }
        Ok(Some(outcome))
    }

    fn finish_accepted_onboarding_repair(
        &self,
        c: &mut OnboardingCheckpoint,
        proposal: &OnboardingRepairProposal,
        event: NostrTransportEvent,
        accepted_endpoints: Vec<String>,
    ) -> Result<bool, AppError> {
        c.relay_answers.drop_expired();
        c.relay_answers.accepted_write = accepted_endpoints
            .iter()
            .map(|endpoint| canonical_relay(endpoint))
            .collect();
        self.ingest_onboarding_directory_event(c, accepted_endpoints, event.clone())?;
        c.records[proposal.step.index()] = Some(event);
        if proposal.step == OnboardingStep::InboxRelays {
            c.seen_signed_inbox_list = true;
            c.snapshot.created_inbox_list = None;
        }
        c.approved = false;
        c.signed_repair = None;
        c.repair_may_have_published = None;
        c.repair_accepted_endpoints = None;
        c.snapshot.proposal = None;
        c.reset_step(proposal.step);
        c.reset_step(OnboardingStep::SingleDevice);
        c.reset_step(OnboardingStep::KeyPackage);
        if proposal.step == OnboardingStep::Relays {
            c.set(
                OnboardingStep::InboxRelays,
                OnboardingStatus::Pending,
                Vec::new(),
            );
            for step in [OnboardingStep::Profile, OnboardingStep::Follows] {
                if c.snapshot.steps[step.index()].status != OnboardingStatus::Skipped {
                    c.reset_step(step);
                }
            }
        }
        self.save_onboarding(c)?;
        Ok(true)
    }

    async fn publish_onboarding_repair(
        &self,
        c: &mut OnboardingCheckpoint,
    ) -> Result<bool, AppError> {
        let proposal = c.snapshot.proposal.clone().ok_or_else(onboarding_error)?;
        // Unsigned manual previews must reach validation below so a stale or
        // modified checkpoint loses approval and can be inspected again.
        if c.signed_repair.is_some()
            && proposal
                .relay_repair
                .as_ref()
                .is_some_and(|repair| repair.mode == OnboardingRelayRepairMode::ManualReview)
        {
            return Err(onboarding_error());
        }
        if let Some(accepted_endpoints) = c.repair_accepted_endpoints.clone() {
            let event = c.signed_repair.clone().ok_or_else(onboarding_error)?;
            return self.finish_accepted_onboarding_repair(c, &proposal, event, accepted_endpoints);
        }
        let account = self.records().resolve(&c.snapshot.account_id_hex)?;
        let signer = match self.app().account_signer_for_summary(&account) {
            Ok(signer) => signer.as_nostr_signer(),
            Err(error) => {
                set_operation_error(c, proposal.step, &error);
                self.save_onboarding(c)?;
                return Ok(false);
            }
        };
        if c.signed_repair.is_none() {
            if self.validate_typed_onboarding_repair(c, &proposal).is_err() {
                // Policy or persisted preview changes invalidate approval. Keep
                // signing fail-closed, save the typed refusal, and stop this
                // pass so callers receive the updated snapshot.
                c.approved = false;
                c.snapshot.proposal = None;
                c.append_relays = false;
                c.manual_relay_edit = false;
                c.set(
                    proposal.step,
                    OnboardingStatus::RetryableFailure,
                    vec![finding(OnboardingIssue::RecordChanged).in_context(
                        OnboardingFindingContext::RepairApproval,
                        OnboardingCheckPurpose::DeclarationValidation,
                    )],
                );
                self.save_onboarding(c)?;
                return Ok(false);
            }
            self.require_live_onboarding_attempt(c)?;
            if account.external_signing {
                c.set(
                    proposal.step,
                    OnboardingStatus::WaitingForSigner,
                    Vec::new(),
                );
                self.save_onboarding(c)?;
            }
            let (tags, content) = relay_repair_event(c, &proposal);
            let signed = match self
                .sign_onboarding_event(
                    c,
                    proposal.step,
                    &account,
                    &signer,
                    tags,
                    content,
                    "onboarding repair",
                )
                .await?
            {
                Ok(event) => event,
                Err(error) => {
                    set_operation_error(c, proposal.step, &error);
                    self.save_onboarding(c)?;
                    return Ok(false);
                }
            };
            c.signed_repair = Some(signed);
            // Record explicit `Some(false)` atomically with the freshly signed
            // event so any already-signed checkpoint with `None` is known to be
            // a legacy pre-upgrade checkpoint and stays conservatively exposed.
            c.repair_may_have_published = Some(false);
            c.set(proposal.step, OnboardingStatus::Checking, Vec::new());
            self.save_onboarding(c)?;
        }
        let event = c.signed_repair.clone().ok_or_else(onboarding_error)?;
        if self.require_live_onboarding_attempt(c).is_err() {
            return Ok(false);
        }
        // Repairs use the effective saved list and the account's declarations.
        // Extra public indexers are for lookup only.
        let (sources, _) = self.onboarding_discovery(c);
        let account_id = c.snapshot.account_id_hex.clone();
        let mut endpoints = self
            .await_while_onboarding_live(
                &account_id,
                c.attempt(),
                self.onboarding_sources_with(c, proposal.step, sources, &[]),
            )
            .await?;
        endpoints.extend(
            proposal
                .read_relays
                .iter()
                .chain(&proposal.write_relays)
                .cloned(),
        );
        let endpoints = self
            .app()
            .inner
            .relay_plane
            .retain_safe_discovered_endpoints(
                endpoints.into_iter().map(TransportEndpoint).collect(),
                "onboarding repair",
            );
        self.require_live_onboarding_attempt(c)?;
        // Persist in-flight exposure BEFORE sending so a crash or interruption
        // mid-publish leaves `Some(true)` on disk and a later retry with only
        // definitive refusals can never erase that earlier exposure. Any
        // already-signed checkpoint without explicit `Some(false)` (including
        // legacy pre-upgrade `None` in any status) stays conservatively exposed.
        let prior_exposed = c.repair_may_have_published != Some(false);
        if c.repair_may_have_published != Some(true) {
            c.repair_may_have_published = Some(true);
            self.save_onboarding(c)?;
        }
        let Some(outcome) = self
            .publish_onboarding_event(c, &account, signer, &endpoints, &event)
            .await?
        else {
            return Ok(false);
        };
        match outcome {
            Ok(outcome) if !outcome.accepted.is_empty() => {
                let accepted_endpoints: Vec<String> = outcome
                    .accepted
                    .into_iter()
                    .map(|receipt| receipt.endpoint.0)
                    .collect();
                // Persist relay acknowledgment BEFORE fallible local directory
                // ingestion so a crash or ingestion error recovers locally
                // without re-publishing or requiring another relay ACK.
                c.repair_accepted_endpoints = Some(accepted_endpoints.clone());
                c.repair_may_have_published = Some(true);
                self.save_onboarding(c)?;
                self.finish_accepted_onboarding_repair(c, &proposal, event, accepted_endpoints)
            }
            outcome => {
                let endpoint_failures = match outcome {
                    Ok(outcome) => outcome.failed,
                    Err(TransportAdapterError::PublishEndpoints(failure)) => {
                        failure.endpoint_failures
                    }
                    Err(error) => {
                        let app_error = onboarding_transport_signer_error(&account, error);
                        if matches!(
                            app_error,
                            AppError::ExternalSignerUnavailable(_)
                                | AppError::ExternalSignerRejected
                        ) {
                            set_operation_error(c, proposal.step, &app_error);
                            self.save_onboarding(c)?;
                            return Ok(false);
                        }
                        Vec::new()
                    }
                };
                let may_have_published = attempt_may_have_published(&endpoints, &endpoint_failures);
                c.repair_may_have_published = Some(prior_exposed || may_have_published);
                let findings = publish_failure_findings(
                    OnboardingFindingContext::RepairPublication,
                    None,
                    &endpoint_failures,
                );
                c.set(proposal.step, OnboardingStatus::RetryableFailure, findings);
                self.save_onboarding(c)?;
                Ok(false)
            }
        }
    }
}

// A published declaration can retain Tor endpoints even without a Tor transport.
fn is_onion_relay(endpoint: &str) -> bool {
    url::Url::parse(endpoint).is_ok_and(|url| {
        matches!(url.scheme(), "ws" | "wss")
            && url
                .domain()
                .is_some_and(|host| host.trim_end_matches('.').ends_with(".onion"))
    })
}

/// Imported identities usually publish their profile and relay lists on
/// general-purpose relays, not on the host's messaging relays. Search the
/// public indexers as well, so absence on the host's relays is never read as a
/// missing record that invites a defaults-only replacement. Inspection dials
/// indexers outside its relay cap. Loopback (development) routes stay
/// hermetic, as they do for public indexer copies.
fn append_public_indexers(
    sources: &mut Vec<String>,
    options: &OnboardingOptions,
    indexers: &[TransportEndpoint],
) {
    let loopback = options
        .default_relays
        .iter()
        .chain(&options.discovery_relays)
        .chain(&options.inbox_relays)
        .any(|endpoint| is_loopback_relay(endpoint));
    if loopback {
        return;
    }
    let mut known: HashSet<String> = sources
        .iter()
        .map(|source| canonical_relay(source))
        .collect();
    for indexer in indexers {
        if known.insert(canonical_relay(&indexer.0)) {
            sources.push(indexer.0.clone());
        }
    }
}

fn is_loopback_relay(endpoint: &str) -> bool {
    url::Url::parse(endpoint).ok().is_some_and(|url| {
        url.host()
            .is_some_and(cgka_traits::app_components::is_loopback_host)
    })
}

fn raw_relay_keys(event: &NostrTransportEvent) -> HashSet<String> {
    let name = if event.kind == 10002 { "r" } else { "relay" };
    event
        .tags
        .iter()
        .filter(|tag| tag.first().is_some_and(|value| value == name))
        .filter_map(|tag| tag.get(1))
        .map(|relay| canonical_relay(relay))
        .collect()
}

fn validate_onboarding_record(event: &NostrTransportEvent) -> Vec<OnboardingFinding> {
    let malformed = match event.kind {
        0 => match serde_json::from_str::<serde_json::Value>(&event.content) {
            Ok(serde_json::Value::Object(map)) => {
                [
                    "name",
                    "display_name",
                    "about",
                    "picture",
                    "banner",
                    "website",
                    "nip05",
                    "lud06",
                    "lud16",
                ]
                .iter()
                .any(|key| {
                    map.get(*key)
                        .is_some_and(|v| !v.is_string() && !v.is_null())
                }) || PROFILE_URL_FIELDS.iter().any(|key| {
                    map.get(*key)
                        .and_then(serde_json::Value::as_str)
                        .filter(|value| !value.is_empty())
                        .is_some_and(|value| normalized_profile_url(value).is_none())
                })
            }
            _ => true,
        },
        3 => event
            .tags
            .iter()
            .filter(|t| t.first().is_some_and(|v| v == "p"))
            .any(|tag| {
                tag.get(1)
                    .is_none_or(|key| key.len() != 64 || PublicKey::from_hex(key).is_err())
            }),
        _ => false,
    };
    if malformed {
        vec![finding(OnboardingIssue::Malformed)]
    } else {
        Vec::new()
    }
}
const PROFILE_URL_FIELDS: [&str; 3] = ["picture", "banner", "website"];
/// An absolute http(s) profile link with a host and no credentials. Clients
/// commonly publish a bare domain such as `www.example.com/page`; only that
/// shape reads as https, so no other scheme or authority can hide behind the
/// prefix. Valid values come back unchanged.
fn normalized_profile_url(value: &str) -> Option<String> {
    let usable = |url: &url::Url| {
        matches!(url.scheme(), "https" | "http")
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
    };
    if url::Url::parse(value).is_ok_and(|url| usable(&url)) {
        return Some(value.to_owned());
    }
    let value = value.trim_matches(|c: char| c.is_ascii_whitespace());
    let authority = &value[..value.find(['/', '?', '#']).unwrap_or(value.len())];
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    let domain = host.contains('.')
        && host.split('.').all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    if !domain
        || port.is_some_and(|port| port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let candidate = format!("https://{value}");
    url::Url::parse(&candidate)
        .is_ok_and(|url| usable(&url) && url.host_str() == Some(&host.to_ascii_lowercase()))
        .then_some(candidate)
}
fn relay_repair_event(
    c: &OnboardingCheckpoint,
    proposal: &OnboardingRepairProposal,
) -> (Vec<Vec<String>>, String) {
    let previous = c.records[proposal.step.index()].as_ref();
    if let Some(repair) = &proposal.relay_repair {
        return (
            repair
                .after_tags
                .iter()
                .map(|tag| tag.fields.clone())
                .collect(),
            repair.proposed_content.clone(),
        );
    }
    if let Some(profile) = &proposal.profile {
        let mut content = previous
            .and_then(|e| serde_json::from_str::<serde_json::Value>(&e.content).ok())
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();
        if let Some(patch) = nostr_directory::profile_content_json(profile).as_object() {
            content.extend(patch.clone());
        }
        // None means preserve; an explicitly supplied empty string clears a
        // field, including one whose remote value had the wrong JSON type.
        for (name, value) in [
            ("name", &profile.name),
            ("display_name", &profile.display_name),
            ("about", &profile.about),
            ("picture", &profile.picture),
            ("banner", &profile.banner),
            ("nip05", &profile.nip05),
            ("lud16", &profile.lud16),
        ] {
            if value.as_ref().is_some_and(String::is_empty) {
                content.remove(name);
            }
        }
        // Publish the https form the validator accepted, so the repaired
        // record no longer depends on that leniency.
        for name in PROFILE_URL_FIELDS {
            if let Some(serde_json::Value::String(value)) = content.get_mut(name)
                && let Some(normalized) = normalized_profile_url(value)
            {
                *value = normalized;
            }
        }
        return (
            previous.map(|e| e.tags.clone()).unwrap_or_default(),
            serde_json::Value::Object(content).to_string(),
        );
    }
    if let Some(follows) = &proposal.follows {
        let mut tags = previous
            .map(|e| {
                e.tags
                    .iter()
                    .filter(|t| {
                        t.first().is_none_or(|v| v != "p")
                            || t.get(1).is_some_and(|key| follows.contains(key))
                    })
                    .cloned()
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        for key in follows {
            if !tags
                .iter()
                .any(|t| t.first().is_some_and(|v| v == "p") && t.get(1) == Some(key))
            {
                tags.push(vec!["p".into(), key.clone()]);
            }
        }
        return (
            tags,
            previous.map(|e| e.content.clone()).unwrap_or_default(),
        );
    }
    let tag_name = if proposal.step == OnboardingStep::Relays {
        "r"
    } else {
        "relay"
    };
    let inherited = previous
        .filter(|_| c.append_relays)
        .map(raw_relay_keys)
        .unwrap_or_default();
    let mut tags = previous
        .map(|e| {
            e.tags
                .iter()
                .filter(|t| c.append_relays || t.first().is_none_or(|v| v != tag_name))
                .cloned()
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let mut relays = proposal.read_relays.clone();
    for relay in &proposal.write_relays {
        if !relays.contains(relay) {
            relays.push(relay.clone());
        }
    }
    for relay in relays {
        if inherited.contains(&canonical_relay(&relay)) {
            continue;
        }
        let mut tag = vec![tag_name.to_owned(), relay.clone()];
        if proposal.step == OnboardingStep::Relays {
            match (
                proposal.read_relays.contains(&relay),
                proposal.write_relays.contains(&relay),
            ) {
                (true, false) => tag.push("read".into()),
                (false, true) => tag.push("write".into()),
                _ => {}
            }
        }
        tags.push(tag);
    }
    (
        tags,
        previous.map(|e| e.content.clone()).unwrap_or_default(),
    )
}

#[cfg(test)]
pub(super) mod tests;

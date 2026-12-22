//! Closed, bounded diagnostics for interactive work and its blockers.
//!
//! Observations own no runtime resources and never change scheduling. Dropping
//! one records cancellation, including cancellation before a queued command runs.
use super::*;

// Only age tracking is capped; all starts, outcomes and active counts remain exact.
#[cfg(feature = "app-performance-telemetry")]
const TRACKED_STARTS: usize = 64;

macro_rules! operations {
    ($($(#[$attr:meta])* $variant:ident => $name:literal),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum RuntimePerformanceOperation { $($(#[$attr])* $variant),+ }
        impl RuntimePerformanceOperation {
            pub const ALL: &'static [Self] = &[$($(#[$attr])* Self::$variant),+];
            pub const fn as_str(self) -> &'static str {
                match self { $($(#[$attr])* Self::$variant => $name),+ }
            }
            #[cfg(feature = "app-performance-telemetry")]
            pub(crate) const fn metric_names(self) -> [&'static str; 11] {
                match self { $($(#[$attr])* Self::$variant => [
                    concat!("app_runtime_", $name, "_started"),
                    concat!("app_runtime_", $name, "_completed"),
                    concat!("app_runtime_", $name, "_successes"),
                    concat!("app_runtime_", $name, "_failures"),
                    concat!("app_runtime_", $name, "_cancelled"),
                    concat!("app_runtime_", $name, "_timeouts"),
                    concat!("app_runtime_", $name, "_not_ready"),
                    concat!("app_runtime_", $name, "_duration_ms"),
                    concat!("app_runtime_", $name, "_in_flight"),
                    concat!("app_runtime_", $name, "_oldest_tracked_in_flight_ms"),
                    concat!("app_runtime_", $name, "_untracked_in_flight"),
                ]),+ }
            }
        }
    };
}

operations! {
    ConversationOpen => "conversation_open",
    ConversationLocalRead => "conversation_local_read",
    ConversationWorkerAcquire => "conversation_worker_acquire",
    ConversationAuthorityAttempt => "conversation_authority_attempt",
    ConversationCaptureQueue => "conversation_capture_queue",
    ConversationCapture => "conversation_capture",
    ConversationPresentation => "conversation_presentation",
    ConversationPresentationIdentityHydration => "conversation_presentation_identity_hydration",
    ConversationPresentationRemaining => "conversation_presentation_remaining",
    ConversationAuthorityReady => "conversation_authority_ready",
    ConversationSendReady => "conversation_send_ready",
    DraftSendCaller => "draft_send_caller",
    DirectSendCaller => "direct_send_caller",
    SendWorkerAcquire => "send_worker_acquire",
    SendAdmission => "send_admission",
    SendQueue => "send_queue",
    SendExecution => "send_execution",
    CatchUpRequested => "catch_up_requested",
    CatchUpAfterMutation => "catch_up_after_mutation",
    CatchUpCoalesced => "catch_up_coalesced",
    ReconnectCommandRejected => "reconnect_command_rejected",
    IngestEngine => "ingest_engine",
    IngestEffectPublish => "ingest_effect_publish",
    WorkerAcquire => "worker_acquire",
    // One per read class of the read-path plan (mdk#3273): how long a host
    // read waits on its account worker before the worker takes it up.
    ReadQueueR1 => "read_queue_r1",
    ReadQueueR2 => "read_queue_r2",
    ReadQueueR3 => "read_queue_r3",
    ReadQueueR4 => "read_queue_r4",
    ReadQueueR5 => "read_queue_r5",
    ReadQueueR6 => "read_queue_r6",
    ReadQueueR7 => "read_queue_r7",
    ReadQueueR8 => "read_queue_r8",
    ReadQueueR9 => "read_queue_r9",
    // The same wait again, for a read that arrived while the worker was
    // inside one of the long units the plan names.
    ReadQueueBehindStartupSync => "read_queue_behind_startup_sync",
    ReadQueueBehindCatchUp => "read_queue_behind_catch_up",
    ReadQueueBehindConvergence => "read_queue_behind_convergence",
    ReadQueueBehindWelcomeFanout => "read_queue_behind_welcome_fanout",
    ReadQueueBehindRepair => "read_queue_behind_repair",
    ReadQueueBehindSend => "read_queue_behind_send",
    ReadQueueBehindInviteOrCreate => "read_queue_behind_invite_or_create",
    ReadQueueBehindMaintenance => "read_queue_behind_maintenance",
    // The same wait for a host mutation (step 3 of the runtime-concurrency
    // review): from just before channel admission until the worker takes it
    // up, for one enqueued while the worker was inside that unit.
    MutationQueueBehindStartupSync => "mutation_queue_behind_startup_sync",
    MutationQueueBehindCatchUp => "mutation_queue_behind_catch_up",
    MutationQueueBehindConvergence => "mutation_queue_behind_convergence",
    MutationQueueBehindWelcomeFanout => "mutation_queue_behind_welcome_fanout",
    MutationQueueBehindRepair => "mutation_queue_behind_repair",
    MutationQueueBehindSend => "mutation_queue_behind_send",
    MutationQueueBehindInviteOrCreate => "mutation_queue_behind_invite_or_create",
    MutationQueueBehindMaintenance => "mutation_queue_behind_maintenance",
    // One per kind of account-worker unit: how long the worker stays in it,
    // and, in `_over_budget`, each one that outlasted the engine's budget for
    // its kind (250 ms foreground, 500 ms background).
    WorkerUnitStartupSync => "worker_unit_startup_sync",
    WorkerUnitStartupSyncOverBudget => "worker_unit_startup_sync_over_budget",
    WorkerUnitCatchUp => "worker_unit_catch_up",
    WorkerUnitCatchUpOverBudget => "worker_unit_catch_up_over_budget",
    WorkerUnitConvergence => "worker_unit_convergence",
    WorkerUnitConvergenceOverBudget => "worker_unit_convergence_over_budget",
    WorkerUnitWelcomeFanout => "worker_unit_welcome_fanout",
    WorkerUnitWelcomeFanoutOverBudget => "worker_unit_welcome_fanout_over_budget",
    WorkerUnitRepair => "worker_unit_repair",
    WorkerUnitRepairOverBudget => "worker_unit_repair_over_budget",
    WorkerUnitSend => "worker_unit_send",
    WorkerUnitSendOverBudget => "worker_unit_send_over_budget",
    WorkerUnitInviteOrCreate => "worker_unit_invite_or_create",
    WorkerUnitInviteOrCreateOverBudget => "worker_unit_invite_or_create_over_budget",
    WorkerUnitMaintenance => "worker_unit_maintenance",
    WorkerUnitMaintenanceOverBudget => "worker_unit_maintenance_over_budget",
    WorkerUnitDelivery => "worker_unit_delivery",
    WorkerUnitDeliveryOverBudget => "worker_unit_delivery_over_budget",
    WorkerUnitRunnerTurn => "worker_unit_runner_turn",
    WorkerUnitRunnerTurnOverBudget => "worker_unit_runner_turn_over_budget",
    // One per network step the account worker awaits today that a later
    // step-3 PR moves to a lane, so its wait stays visible once it moves.
    SendPublication => "send_publication",
    KeyPackageResolution => "key_package_resolution",
    // Zero-duration counts per member a create, invite or invite recovery
    // selected: its KeyPackage read heard every relay it asked (success) or
    // not (failure), and each relay that read asked answered (success) or
    // not (failure).
    MemberKeyPackageRead => "member_key_package_read",
    MemberKeyPackageRelayRead => "member_key_package_relay_read",
    SignInSlotRead => "sign_in_slot_read",
    RelayLimitLookup => "relay_limit_lookup",
    RouteRefresh => "route_refresh",
    RelayReconnect => "relay_reconnect",
    GroupImageUpload => "group_image_upload",
    // Each call to a remote signer (NIP-46 or a host signer) made inside
    // the account worker, which waits for it.
    WorkerRemoteSignerCall => "worker_remote_signer_call",
    // One per version of the account's published read state (mdk#3273): the
    // worker building and swapping it in at a quiescent point.
    ReadStatePublish => "read_state_publish",
    LifecycleLockWait => "lifecycle_lock_wait",
    AccountStartup => "account_startup",
    AccountStartupRetrySuppressed => "account_startup_retry_suppressed",
    // One per `AccountStartupStage`: one span per stage a starting account
    // worker enters, ending as a timeout if its ready-wait expired there.
    AccountStartupSpawned => "account_startup_spawned",
    AccountStartupOpenQueued => "account_startup_open_queued",
    AccountStartupAccountState => "account_startup_account_state",
    AccountStartupSessionOpen => "account_startup_session_open",
    AccountStartupClientRestore => "account_startup_client_restore",
    AccountStartupReadyHandoff => "account_startup_ready_handoff",
    WorkerHydration => "worker_hydration",
    WorkerCatchUp => "worker_catch_up",
    WorkerConvergence => "worker_convergence",
    WorkerReceive => "worker_receive",
    WorkerReconnectWait => "worker_reconnect_wait",
    WorkerReopen => "worker_reopen",
    WorkerMaintenance => "worker_maintenance",
    // One per phase of a maintenance tick (mdk#2923), timed inside
    // `worker_maintenance`, plus the passes and blocking batches a tick sets off.
    WorkerMaintenanceContentBackfill => "worker_maintenance_content_backfill",
    WorkerMaintenanceLegacyPromotion => "worker_maintenance_legacy_promotion",
    WorkerMaintenanceCompaction => "worker_maintenance_compaction",
    WorkerMaintenanceHousekeepingBatch => "worker_maintenance_housekeeping_batch",
    WorkerMaintenanceKeyPackageCatchUp => "worker_maintenance_key_package_catch_up",
    WorkerMaintenancePush => "worker_maintenance_push",
    WorkerMaintenanceRecovery => "worker_maintenance_recovery",
    WorkerMaintenancePostJoin => "worker_maintenance_post_join",
    WorkerMaintenanceDue => "worker_maintenance_due",
    WorkerMaintenanceAppPasses => "worker_maintenance_app_passes",
    WorkerMaintenanceSession => "worker_maintenance_session",
    WorkerMaintenanceEffects => "worker_maintenance_effects",
    WorkerMaintenanceHistoryDispatch => "worker_maintenance_history_dispatch",
    WorkerMaintenanceRatchetTreeFetch => "worker_maintenance_ratchet_tree_fetch",
    WorkerMaintenanceRatchetTreeCustody => "worker_maintenance_ratchet_tree_custody",
    // The read of when session maintenance next has work (mdk#3265), once
    // per wake that may have moved it.
    WorkerMaintenanceNextDue => "worker_maintenance_next_due",
    // The same read made by the maintenance tick's watchdog, counted apart
    // so the change-driven reads above stay visible on their own.
    WatchdogMaintenanceNextDue => "watchdog_maintenance_next_due",
    // A job the worker's schedule drives had work with no wake or deadline
    // pending, found by the maintenance tick's watchdog (mdk#2923 step B).
    WatchdogMissedWakeRecovery => "watchdog_missed_wake_recovery",
    WatchdogMissedWakePostJoin => "watchdog_missed_wake_post_join",
    WatchdogMissedWakeAttachmentPass => "watchdog_missed_wake_attachment_pass",
    WatchdogMissedWakeAvatarPass => "watchdog_missed_wake_avatar_pass",
    WatchdogMissedWakePresentationPass => "watchdog_missed_wake_presentation_pass",
    WatchdogMissedWakeLocalSubmission => "watchdog_missed_wake_local_submission",
    WatchdogMissedWakeContentBackfill => "watchdog_missed_wake_content_backfill",
    WatchdogMissedWakeLegacyPromotion => "watchdog_missed_wake_legacy_promotion",
    WatchdogMissedWakeDevicePairing => "watchdog_missed_wake_device_pairing",
    WatchdogMissedWakeHousekeeping => "watchdog_missed_wake_housekeeping",
    WatchdogMissedWakeKeyPackageCatchUp => "watchdog_missed_wake_key_package_catch_up",
    WatchdogMissedWakePush => "watchdog_missed_wake_push",
    WatchdogMissedWakeHistoryDispatch => "watchdog_missed_wake_history_dispatch",
    WatchdogMissedWakeRatchetTreeFetch => "watchdog_missed_wake_ratchet_tree_fetch",
    WatchdogMissedWakeRatchetTreeCustody => "watchdog_missed_wake_ratchet_tree_custody",
    // Session maintenance had work due that its deadline should already have
    // run, and the relay-config retry had no deadline (mdk#3265).
    WatchdogMissedWakeSessionMaintenance => "watchdog_missed_wake_session_maintenance",
    WatchdogMissedWakeRelayConfig => "watchdog_missed_wake_relay_config",
    WorkerPresentationPass => "worker_presentation_pass",
    WorkerAvatarPass => "worker_avatar_pass",
    WorkerAttachmentPass => "worker_attachment_pass",
    WorkerMediaSweep => "worker_media_sweep",
    WorkerUploadPromotion => "worker_upload_promotion",
    // One full native replay synchronization, by trigger (mdk#2923).
    ReplaySyncSourcesChanged => "replay_sync_sources_changed",
    ReplaySyncSourcesChangedPending => "replay_sync_sources_changed_pending",
    ReplaySyncRetry => "replay_sync_retry",
    ReplaySyncRetryPending => "replay_sync_retry_pending",
    Ingest => "ingest",
    StorageConnectionWait => "storage_connection_wait",
    StorageReadOnlyConnectionWait => "storage_read_only_connection_wait",
    StorageTransaction => "storage_transaction",
    StorageWriteBegin => "storage_write_begin",
    StorageSessionWriteBegin => "storage_session_write_begin",
    ProjectionCheckpoint => "projection_checkpoint",
    ProjectionCheckpointSkipped => "projection_checkpoint_skipped",
    ProjectionCheckpointSkippedInvalidated => "projection_checkpoint_skipped_invalidated",
    HostConversationLocalVisible => "host_conversation_local_visible",
    HostConversationComposerReady => "host_conversation_composer_ready",
    HostLinuxStartupBeforeVault => "host_linux_startup_before_vault",
    HostLinuxStartupAfterVault => "host_linux_startup_after_vault",
    HostWindowInit => "host_window_init",
    HostFontsInit => "host_fonts_init",
    HostRuntimeInit => "host_runtime_init",
    HostAccountLoad => "host_account_load",
    HostAccountSwitch => "host_account_switch",
    HostFrameUpdate => "host_frame_update",
    HostFrameLayout => "host_frame_layout",
    HostFrameDraw => "host_frame_draw",
    HostFramePresent => "host_frame_present",
    HostLinuxFramePostPresent => "host_linux_frame_post_present",
    HostLinuxFrameUntilPresent => "host_linux_frame_until_present",
    HostLinuxFrameIdleWait => "host_linux_frame_idle_wait",
    HostChatListLoad => "host_chat_list_load",
    HostContactsLoad => "host_contacts_load",
    HostArchivedChatListLoad => "host_archived_chat_list_load",
    HostProfileLoad => "host_profile_load",
    HostProfileRead => "host_profile_read",
    HostTimelineOpen => "host_timeline_open",
    HostTimelinePage => "host_timeline_page",
    HostTimelineHandoff => "host_timeline_handoff",
    HostTimelineApply => "host_timeline_apply",
    HostMessageSend => "host_message_send",
    HostMessageSearch => "host_message_search",
    HostConversationSearch => "host_conversation_search",
    HostMediaQueueWait => "host_media_queue_wait",
    HostMediaPrepare => "host_media_prepare",
    HostMediaLoad => "host_media_load",
    HostMediaCacheRead => "host_media_cache_read",
    HostMediaDecode => "host_media_decode",
    HostMediaApply => "host_media_apply",
    HostLinuxVaultDeriveKey => "host_linux_vault_derive_key",
    HostLinuxVaultOpen => "host_linux_vault_open",
    HostLinuxVaultCreate => "host_linux_vault_create",
    HostLinuxVaultPersist => "host_linux_vault_persist",
    HostSettingsSave => "host_settings_save",
    #[cfg(any(test, feature = "test-support"))]
    ForgetAdmissionToEngine => "forget_admission_to_engine",
    #[cfg(any(test, feature = "test-support"))]
    ForgetEngine => "forget_engine",
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimePerformanceSnapshot {
    pub operation: RuntimePerformanceOperation,
    pub started: u64,
    /// All terminal outcomes, including cancellation, timeout and not-ready.
    pub completed: u64,
    pub successes: u64,
    pub failures: u64,
    pub cancelled: u64,
    pub timeouts: u64,
    pub not_ready: u64,
    pub in_flight: u64,
    /// Oldest of at most 64 tracked starts; a lower bound if tracking overflowed.
    pub oldest_tracked_in_flight_ms: u64,
    pub untracked_in_flight: u64,
    pub duration_ms: DurationHistogramSnapshot,
}

#[cfg(feature = "app-performance-telemetry")]
#[derive(Debug, Default)]
struct OperationState {
    started: u64,
    completed: u64,
    successes: u64,
    failures: u64,
    cancelled: u64,
    timeouts: u64,
    not_ready: u64,
    active: u64,
    starts: Vec<Option<Instant>>,
    duration: DurationHistogram,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Success,
    Failure,
    Cancelled,
    Timeout,
    NotReady,
}

impl Outcome {
    /// What a finished result records: success, or the outcome its error converts into.
    /// `marmot-app` converts its own errors (`app_outcome`); recording never names them.
    #[cfg(any(feature = "app-performance-telemetry", test, feature = "test-support"))]
    pub(crate) fn of<T, E>(result: &Result<T, E>) -> Self
    where
        for<'e> Self: From<&'e E>,
    {
        match result {
            Ok(_) => Self::Success,
            Err(error) => Self::from(error),
        }
    }
}

/// Test hook for `marmot-app`'s outcome table (#2627): [`Outcome::of`].
#[cfg(any(test, feature = "test-support"))]
impl Outcome {
    pub fn of_for_test<T, E>(result: &Result<T, E>) -> Self
    where
        for<'e> Self: From<&'e E>,
    {
        Self::of(result)
    }
}

#[cfg(feature = "app-performance-telemetry")]
impl OperationState {
    fn finish(&mut self, outcome: Outcome, duration: Duration) {
        self.completed += 1;
        match outcome {
            Outcome::Success => self.successes += 1,
            Outcome::Failure => self.failures += 1,
            Outcome::Cancelled => self.cancelled += 1,
            Outcome::Timeout => self.timeouts += 1,
            Outcome::NotReady => self.not_ready += 1,
        }
        self.duration.record(duration);
    }
    fn snapshot(&self, operation: RuntimePerformanceOperation) -> RuntimePerformanceSnapshot {
        let tracked = self.starts.iter().flatten().count() as u64;
        RuntimePerformanceSnapshot {
            operation,
            started: self.started,
            completed: self.completed,
            successes: self.successes,
            failures: self.failures,
            cancelled: self.cancelled,
            timeouts: self.timeouts,
            not_ready: self.not_ready,
            in_flight: self.active,
            oldest_tracked_in_flight_ms: self
                .starts
                .iter()
                .flatten()
                .map(|s| millis(s.elapsed()))
                .max()
                .unwrap_or(0),
            untracked_in_flight: self.active.saturating_sub(tracked),
            duration_ms: self.duration.snapshot(),
        }
    }
}
#[cfg(feature = "app-performance-telemetry")]
fn millis(duration: Duration) -> u64 {
    duration.as_millis().min(u64::MAX as u128) as u64
}

// Each operation has a separate completed-only lock, independent of live-start
// tracking. Counts, buckets and sums enter a snapshot as one complete sample.
#[cfg(feature = "app-performance-telemetry")]
#[derive(Debug, Default)]
struct CompletedState {
    outcomes: [u64; 5],
    duration: DurationHistogram,
}
#[cfg(feature = "app-performance-telemetry")]
impl CompletedState {
    fn record(&mut self, outcome: Outcome, duration: Duration) {
        let index = match outcome {
            Outcome::Success => 0,
            Outcome::Failure => 1,
            Outcome::Cancelled => 2,
            Outcome::Timeout => 3,
            Outcome::NotReady => 4,
        };
        self.outcomes[index] += 1;
        self.duration.record(duration);
    }
    fn add_to(&self, snapshot: &mut RuntimePerformanceSnapshot, observed_sum_us: u64) -> u64 {
        let [successes, failures, cancelled, timeouts, not_ready] = self.outcomes;
        let completed = successes + failures + cancelled + timeouts + not_ready;
        snapshot.started += completed;
        snapshot.completed += completed;
        snapshot.successes += successes;
        snapshot.failures += failures;
        snapshot.cancelled += cancelled;
        snapshot.timeouts += timeouts;
        snapshot.not_ready += not_ready;
        for (bucket, count) in snapshot
            .duration_ms
            .buckets
            .iter_mut()
            .zip(&self.duration.buckets)
        {
            bucket.count += count;
        }
        snapshot.duration_ms.overflow_count += self.duration.overflow;
        let sum_us = observed_sum_us.saturating_add(self.duration.sum_us);
        snapshot.duration_ms.sum_ms = sum_us / 1_000;
        sum_us
    }
}

#[cfg(feature = "app-performance-telemetry")]
#[derive(Debug, Default)]
struct OperationTelemetry {
    observed: Mutex<OperationState>,
    recorded: Mutex<CompletedState>,
}
#[cfg(feature = "app-performance-telemetry")]
#[derive(Clone, Debug)]
pub(crate) struct RuntimeTelemetry(
    Arc<[OperationTelemetry; RuntimePerformanceOperation::ALL.len()]>,
);
#[cfg(feature = "app-performance-telemetry")]
impl Default for RuntimeTelemetry {
    fn default() -> Self {
        // Build each operation's record in its heap slot. The whole array is
        // hundreds of KiB, and built by value an unoptimized build keeps it,
        // and its copies, on the caller's stack: a host thread with a small
        // stack, when a host opens the runtime from one.
        let operations: Arc<[OperationTelemetry]> = RuntimePerformanceOperation::ALL
            .iter()
            .map(|_| OperationTelemetry::default())
            .collect();
        Self(
            operations
                .try_into()
                .expect("one record per runtime operation"),
        )
    }
}
#[cfg(feature = "app-performance-telemetry")]
impl RuntimeTelemetry {
    fn operation(&self, operation: RuntimePerformanceOperation) -> &OperationTelemetry {
        &self.0[operation as usize]
    }
    #[cfg(test)]
    pub(super) fn snapshot(&self) -> Vec<RuntimePerformanceSnapshot> {
        self.snapshot_with_sums(None)
    }

    pub(super) fn snapshot_with_sums(
        &self,
        mut sums: Option<&mut super::DurationSums>,
    ) -> Vec<RuntimePerformanceSnapshot> {
        RuntimePerformanceOperation::ALL
            .iter()
            .map(|op| {
                let state = self.operation(*op);
                let (mut snapshot, observed_sum_us) = {
                    let observed = state.observed.lock().unwrap_or_else(|e| e.into_inner());
                    (observed.snapshot(*op), observed.duration.sum_us)
                };
                let sum_us = state
                    .recorded
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .add_to(&mut snapshot, observed_sum_us);
                if let Some(sums) = sums.as_deref_mut() {
                    sums.insert(op.metric_names()[7], sum_us);
                }
                snapshot
            })
            .collect()
    }
}

/// A cancellation-safe timing observation. Contains only a closed operation and
/// monotonic start; never holds a client, database, account or user identifier.
#[cfg(feature = "app-performance-telemetry")]
pub struct Observation {
    telemetry: RuntimeTelemetry,
    operation: RuntimePerformanceOperation,
    started: Instant,
    slot: Option<usize>,
    finished: bool,
}
#[cfg(feature = "app-performance-telemetry")]
impl std::fmt::Debug for Observation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Observation")
            .field("operation", &self.operation)
            .finish_non_exhaustive()
    }
}
#[cfg(feature = "app-performance-telemetry")]
impl Observation {
    pub fn finish(mut self, outcome: Outcome) {
        self.complete(outcome);
    }
    pub fn finish_app<T, E>(self, result: &Result<T, E>)
    where
        for<'e> Outcome: From<&'e E>,
    {
        self.finish(Outcome::of(result));
    }
    fn complete(&mut self, outcome: Outcome) {
        if self.finished {
            return;
        }
        let mut state = self
            .telemetry
            .operation(self.operation)
            .observed
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        state.active -= 1;
        if let Some(slot) = self.slot {
            state.starts[slot] = None;
        }
        state.finish(outcome, self.started.elapsed());
        self.finished = true;
    }
}
#[cfg(feature = "app-performance-telemetry")]
impl Drop for Observation {
    fn drop(&mut self) {
        self.complete(Outcome::Cancelled);
    }
}

#[cfg(feature = "app-performance-telemetry")]
impl AppPerformanceTelemetry {
    pub(crate) async fn measure_app<T, E>(
        &self,
        operation: RuntimePerformanceOperation,
        work: impl Future<Output = Result<T, E>>,
    ) -> Result<T, E>
    where
        for<'e> Outcome: From<&'e E>,
    {
        let observation = self.observe(operation);
        let result = work.await;
        observation.finish_app(&result);
        result
    }
    pub(crate) fn observe(&self, operation: RuntimePerformanceOperation) -> Observation {
        let started = Instant::now();
        let mut state = self
            .runtime
            .operation(operation)
            .observed
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        state.started += 1;
        state.active += 1;
        let slot = if let Some(index) = state.starts.iter().position(Option::is_none) {
            state.starts[index] = Some(started);
            Some(index)
        } else if state.starts.len() < TRACKED_STARTS {
            state.starts.push(Some(started));
            Some(state.starts.len() - 1)
        } else {
            None
        };
        Observation {
            telemetry: self.runtime.clone(),
            operation,
            started,
            slot,
            finished: false,
        }
    }
    pub(crate) fn record_runtime(
        &self,
        operation: RuntimePerformanceOperation,
        duration: Duration,
        outcome: Outcome,
    ) {
        self.runtime
            .operation(operation)
            .recorded
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record(outcome, duration);
    }
}

/// A timing handle with no state in builds without app performance collection.
#[cfg(not(feature = "app-performance-telemetry"))]
#[derive(Debug)]
pub struct Observation {
    _private: (),
}

#[cfg(not(feature = "app-performance-telemetry"))]
impl Drop for Observation {
    #[inline]
    fn drop(&mut self) {}
}

#[cfg(not(feature = "app-performance-telemetry"))]
impl Observation {
    #[inline]
    pub fn finish(self, _outcome: Outcome) {}

    #[inline]
    pub fn finish_app<T, E>(self, _result: &Result<T, E>)
    where
        for<'e> Outcome: From<&'e E>,
    {
    }
}

#[cfg(not(feature = "app-performance-telemetry"))]
impl AppPerformanceTelemetry {
    #[inline]
    pub(crate) async fn measure_app<T, E>(
        &self,
        _operation: RuntimePerformanceOperation,
        work: impl Future<Output = Result<T, E>>,
    ) -> Result<T, E>
    where
        for<'e> Outcome: From<&'e E>,
    {
        work.await
    }

    #[inline]
    pub(crate) fn observe(&self, _operation: RuntimePerformanceOperation) -> Observation {
        Observation { _private: () }
    }

    #[inline]
    pub(crate) fn record_runtime(
        &self,
        _operation: RuntimePerformanceOperation,
        _duration: Duration,
        _outcome: Outcome,
    ) {
    }
}

#[cfg(all(test, feature = "app-performance-telemetry"))]
mod tests {
    use super::*;
    #[test]
    fn completed_recording_does_not_wait_for_live_observations() {
        let telemetry = AppPerformanceTelemetry::default();
        let operation = RuntimePerformanceOperation::StorageConnectionWait;
        let guard = telemetry
            .runtime
            .operation(operation)
            .observed
            .lock()
            .unwrap();
        let copy = telemetry.clone();
        let (done, received) = std::sync::mpsc::channel();
        let recorder = std::thread::spawn(move || {
            copy.record_runtime(operation, Duration::from_millis(2), Outcome::Success);
            done.send(()).unwrap();
        });
        let result = received.recv_timeout(Duration::from_secs(2));
        drop(guard);
        recorder.join().unwrap();
        result.expect("completed storage recording must not wait for the live-observation lock");
    }

    #[test]
    fn concurrent_completed_recording_preserves_all_counts_and_durations() {
        let telemetry = AppPerformanceTelemetry::default();
        let recorder = crate::PerformanceRecorder::from(&telemetry);
        let operation = RuntimePerformanceOperation::StorageConnectionWait;
        let boundary = std::sync::Barrier::new(6);
        let mut captures = Vec::new();
        std::thread::scope(|scope| {
            for outcome in [
                Outcome::Success,
                Outcome::Failure,
                Outcome::Cancelled,
                Outcome::Timeout,
                Outcome::NotReady,
            ] {
                let recorder = &recorder;
                let boundary = &boundary;
                scope.spawn(move || {
                    for _ in 0..100 {
                        boundary.wait();
                        for _ in 0..10 {
                            recorder.record_runtime(operation, Duration::from_micros(750), outcome);
                        }
                        boundary.wait();
                    }
                });
            }
            for _ in 0..100 {
                boundary.wait();
                for _ in 0..4 {
                    let (snapshot, sums) = telemetry.snapshot_for_export();
                    let sample = snapshot
                        .runtime_operations
                        .iter()
                        .find(|s| s.operation == operation);
                    captures.push((
                        sample.map(|sample| sample.completed),
                        sample.map(|sample| {
                            sample.successes
                                + sample.failures
                                + sample.cancelled
                                + sample.timeouts
                                + sample.not_ready
                        }),
                        sample.map(|sample| sample.duration_ms.sample_count()),
                        sums.get(operation.metric_names()[7]).copied(),
                    ));
                }
                boundary.wait();
            }
        });
        // Assert after joining so a regression cannot strand writers at a barrier.
        // Every capture is a possible export baseline: no partial sample may cross it.
        for (completed, outcomes, count, sum) in captures {
            let completed = completed.expect("snapshot must include the completed operation");
            let outcomes = outcomes.expect("snapshot must include the outcome counts");
            let count = count.expect("snapshot must include the sample count");
            let sum = sum.expect("snapshot must include the precise sum");
            assert_eq!(completed, count);
            assert_eq!(outcomes, count);
            assert_eq!(sum, count * 750);
        }
        let snapshot = telemetry
            .runtime
            .snapshot()
            .into_iter()
            .find(|snapshot| snapshot.operation == operation)
            .unwrap();
        assert_eq!(
            (snapshot.started, snapshot.completed, snapshot.in_flight),
            (5_000, 5_000, 0)
        );
        assert_eq!(
            [
                snapshot.successes,
                snapshot.failures,
                snapshot.cancelled,
                snapshot.timeouts,
                snapshot.not_ready
            ],
            [1_000; 5]
        );
        assert_eq!(snapshot.duration_ms.buckets[0].count, 5_000);
        assert_eq!(snapshot.duration_ms.sum_ms, 3_750);
        assert_eq!(snapshot.duration_ms.overflow_count, 0);

        // Externally supplied host durations must saturate on the completed path too.
        recorder.record_runtime(operation, Duration::MAX, Outcome::Success);
        recorder.record_runtime(operation, Duration::from_millis(2), Outcome::Success);
        let saturated = telemetry
            .runtime
            .snapshot()
            .into_iter()
            .find(|snapshot| snapshot.operation == operation)
            .unwrap();
        assert_eq!(saturated.duration_ms.sum_ms, u64::MAX / 1_000);
        assert_eq!(saturated.duration_ms.overflow_count, 1);
        assert_eq!(saturated.duration_ms.buckets[0].count, 5_000);
        assert_eq!(saturated.duration_ms.buckets[1].count, 1);
        assert_eq!(
            (saturated.started, saturated.completed, saturated.successes),
            (5_002, 5_002, 1_002)
        );
    }

    #[test]
    fn completed_runtime_histograms_preserve_microsecond_sum_and_full_duration_buckets() {
        let telemetry = AppPerformanceTelemetry::default();
        let recorder = crate::PerformanceRecorder::from(&telemetry);
        for _ in 0..1_000 {
            recorder.record_runtime(
                RuntimePerformanceOperation::ReadStatePublish,
                Duration::from_micros(500),
                Outcome::Success,
            );
        }
        for _ in 0..4 {
            recorder.record_runtime(
                RuntimePerformanceOperation::ConversationOpen,
                Duration::from_micros(1_500),
                Outcome::Success,
            );
        }

        let snapshots = telemetry.runtime.snapshot();
        let publish = snapshots
            .iter()
            .find(|s| s.operation == RuntimePerformanceOperation::ReadStatePublish)
            .unwrap();
        assert_eq!(publish.duration_ms.sample_count(), 1_000);
        assert_eq!(publish.duration_ms.sum_ms, 500);
        assert_eq!(publish.duration_ms.buckets[0].upper_bound_ms, 1);
        assert_eq!(publish.duration_ms.buckets[0].count, 1_000);

        let open = snapshots
            .iter()
            .find(|s| s.operation == RuntimePerformanceOperation::ConversationOpen)
            .unwrap();
        assert_eq!(open.duration_ms.sample_count(), 4);
        assert_eq!(open.duration_ms.sum_ms, 6);
        assert_eq!(open.duration_ms.buckets[0].count, 0);
        assert_eq!(open.duration_ms.buckets[1].upper_bound_ms, 2);
        assert_eq!(open.duration_ms.buckets[1].count, 4);

        // The same two samples must give the same total regardless of the recording path.
        for observed_samples in 0..=2 {
            let mixed = AppPerformanceTelemetry::default();
            for sample in 0..2 {
                if sample < observed_samples {
                    mixed
                        .runtime
                        .operation(RuntimePerformanceOperation::ConversationOpen)
                        .observed
                        .lock()
                        .unwrap()
                        .finish(Outcome::Success, Duration::from_micros(1_500));
                } else {
                    mixed.record_runtime(
                        RuntimePerformanceOperation::ConversationOpen,
                        Duration::from_micros(1_500),
                        Outcome::Success,
                    );
                }
            }
            let snapshot = mixed
                .snapshot()
                .runtime_operations
                .into_iter()
                .find(|s| s.operation == RuntimePerformanceOperation::ConversationOpen)
                .unwrap();
            assert_eq!(snapshot.duration_ms.sum_ms, 3);
            assert_eq!(snapshot.duration_ms.buckets[1].count, 2);
        }
    }

    fn sample(t: &AppPerformanceTelemetry) -> RuntimePerformanceSnapshot {
        t.runtime
            .snapshot()
            .into_iter()
            .find(|s| s.operation == RuntimePerformanceOperation::ConversationOpen)
            .unwrap()
    }
    #[test]
    fn live_cancelled_and_terminal_outcomes_balance() {
        let t = AppPerformanceTelemetry::default();
        let recorder = crate::PerformanceRecorder::from(&t);
        let live = recorder.observe(RuntimePerformanceOperation::ConversationOpen);
        assert_eq!(sample(&t).in_flight, 1);
        assert_eq!(sample(&t).completed, 0);
        drop(live);
        for outcome in [
            Outcome::Success,
            Outcome::Failure,
            Outcome::Timeout,
            Outcome::NotReady,
        ] {
            recorder
                .observe(RuntimePerformanceOperation::ConversationOpen)
                .finish(outcome);
        }
        let s = sample(&t);
        assert_eq!((s.started, s.completed, s.in_flight), (5, 5, 0));
        assert_eq!(
            (
                s.successes,
                s.failures,
                s.cancelled,
                s.timeouts,
                s.not_ready
            ),
            (1, 1, 1, 1, 1)
        );
        assert_eq!(
            s.duration_ms.buckets.iter().map(|b| b.count).sum::<u64>()
                + s.duration_ms.overflow_count,
            5
        );
    }
    #[tokio::test]
    async fn measured_results_are_returned_and_recorded_exactly_once() {
        #[derive(Debug, PartialEq, Eq)]
        struct Failure(Outcome, &'static str);
        impl From<&Failure> for Outcome {
            fn from(error: &Failure) -> Self {
                error.0
            }
        }
        let telemetry = AppPerformanceTelemetry::default();
        let recorder = crate::PerformanceRecorder::from(&telemetry);
        for expected in [
            Ok("original success"),
            Err(Failure(Outcome::Failure, "original failure")),
            Err(Failure(Outcome::Timeout, "original timeout")),
            Err(Failure(Outcome::NotReady, "original unavailable")),
        ] {
            let input = match &expected {
                Ok(value) => Ok(*value),
                Err(Failure(outcome, message)) => Err(Failure(*outcome, message)),
            };
            let result = recorder
                .measure_app(
                    RuntimePerformanceOperation::ConversationOpen,
                    std::future::ready(input),
                )
                .await;
            assert_eq!(result, expected);
        }
        let snapshot = sample(&telemetry);
        assert_eq!(
            (snapshot.started, snapshot.completed, snapshot.in_flight),
            (4, 4, 0)
        );
        assert_eq!(
            (
                snapshot.successes,
                snapshot.failures,
                snapshot.timeouts,
                snapshot.not_ready,
                snapshot.cancelled
            ),
            (1, 1, 1, 1, 0)
        );
        assert_eq!(snapshot.duration_ms.sample_count(), 4);
    }

    #[test]
    fn age_tracking_is_bounded_but_counts_are_not_lost() {
        let t = AppPerformanceTelemetry::default();
        let mut live = (0..TRACKED_STARTS + 10)
            .map(|_| t.observe(RuntimePerformanceOperation::ConversationOpen))
            .collect::<Vec<_>>();
        assert_eq!(sample(&t).untracked_in_flight, 10);

        // Age calculation gets explicit historical Instant values in its private
        // state fixture. The actual observe/finish path still owns allocation,
        // removal and reuse; no elapsed-time sleep controls this assertion.
        let first_start = live[0].started;
        let oldest = first_start - Duration::from_secs(20);
        let next_oldest = first_start - Duration::from_secs(10);
        {
            let mut state = t
                .runtime
                .operation(RuntimePerformanceOperation::ConversationOpen)
                .observed
                .lock()
                .unwrap();
            state.starts[live[0].slot.unwrap()] = Some(oldest);
            state.starts[live[1].slot.unwrap()] = Some(next_oldest);
        }
        let before = millis(oldest.elapsed());
        let age = sample(&t).oldest_tracked_in_flight_ms;
        assert!(before <= age && age <= millis(oldest.elapsed()));
        live.remove(0).finish(Outcome::Success);
        let before = millis(next_oldest.elapsed());
        let age = sample(&t).oldest_tracked_in_flight_ms;
        assert!(before <= age && age <= millis(next_oldest.elapsed()));
        let reused = t.observe(RuntimePerformanceOperation::ConversationOpen);
        assert_eq!(sample(&t).untracked_in_flight, 10);
        drop(live);
        drop(reused);
        assert_eq!(
            (sample(&t).in_flight, sample(&t).untracked_in_flight),
            (0, 0)
        );
        assert_eq!(sample(&t).started, sample(&t).completed);
    }
    /// A host opens the runtime on its own thread, which can have a small
    /// stack (a Swift cooperative thread has 512 KiB). Building the per-series
    /// records by value took about 490 KiB of it in a debug build and
    /// overflowed once the series list grew (mdk#3452).
    #[test]
    fn the_series_records_build_on_a_small_host_stack() {
        let built = std::thread::Builder::new()
            .stack_size(128 * 1024)
            .spawn(|| RuntimeTelemetry::default().snapshot().len())
            .unwrap()
            .join()
            .unwrap();
        assert_eq!(built, RuntimePerformanceOperation::ALL.len());
    }
    #[test]
    fn every_series_exists_before_its_first_observation() {
        let snapshots = RuntimeTelemetry::default().snapshot();
        assert_eq!(snapshots.len(), RuntimePerformanceOperation::ALL.len());
        assert!(
            snapshots
                .iter()
                .all(|s| s.started == 0 && s.duration_ms.buckets.len() == 27)
        );
    }
}

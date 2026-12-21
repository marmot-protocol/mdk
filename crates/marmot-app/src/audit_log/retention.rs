//! Local forensic retention: a host-configured maximum age and per-account
//! size budget, independent of recording consent and upload.

use crate::runtime::RuntimeLifecycle;
use crate::{AppError, MarmotApp};
use marmot_forensics::ForensicRecorder;
use marmot_forensics::local_delivery::{DeliveryCursorView, SourceDelivery};
use marmot_observability::{
    AuditExpiryOutcome, DiagnosticsPermit, MaintenanceHealth, MaintenanceHealthState,
    ProductRecorder, permit_valid,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use storage_sqlite::StoredAuditLogRetention;
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::JoinHandle;

/// The receiver accepts records up to 30 days old, so files are never kept
/// longer.
pub const AUDIT_LOG_MAX_AGE_DAYS: u32 = 30;
pub const AUDIT_LOG_DEFAULT_MAX_BYTES_PER_ACCOUNT: u64 = 256 * 1024 * 1024;
/// A smaller budget would evict the few segments a delivery pass is reading.
pub const AUDIT_LOG_MIN_MAX_BYTES_PER_ACCOUNT: u64 = 16 * 1024 * 1024;
const DAY: Duration = Duration::from_secs(24 * 60 * 60);
const AUDIT_RETENTION_SWEEP_INTERVAL: Duration = Duration::from_secs(60 * 60);
const AUDIT_EXPIRY_STALL_AGE: Duration = AUDIT_RETENTION_SWEEP_INTERVAL.saturating_mul(2);
const AUDIT_EXPIRY_CLOCK_TOLERANCE: Duration = Duration::from_secs(5);
/// Recording activity and delivery passes request budget checks; a replay
/// storm seals several segments a minute. Run at most one per this spacing.
const AUDIT_BUDGET_CHECK_SPACING: Duration = Duration::from_secs(30);
const DELIVERY_STATE_DIR: &str = "audit-otlp-delivery-v5";

/// Host-configured local audit retention, persisted in shared storage.
///
/// A file older than `max_age_days` is deleted whether or not it was
/// delivered; deleting undelivered data records an `ExpiredUndelivered` gap in
/// the account's v5 delivery cursor. Above `max_bytes_per_account`, the oldest
/// sealed segments are deleted only when no delivery cursor still owes them.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditLogRetention {
    pub max_age_days: u32,
    pub max_bytes_per_account: u64,
}

impl Default for AuditLogRetention {
    fn default() -> Self {
        Self {
            max_age_days: AUDIT_LOG_MAX_AGE_DAYS,
            max_bytes_per_account: AUDIT_LOG_DEFAULT_MAX_BYTES_PER_ACCOUNT,
        }
    }
}

impl AuditLogRetention {
    /// Clamp to what retention enforces and storage holds: 1 to 30 days, and
    /// a budget from [`AUDIT_LOG_MIN_MAX_BYTES_PER_ACCOUNT`] to `i64::MAX`.
    pub fn normalized(self) -> Self {
        Self {
            max_age_days: self.max_age_days.clamp(1, AUDIT_LOG_MAX_AGE_DAYS),
            max_bytes_per_account: self
                .max_bytes_per_account
                .clamp(AUDIT_LOG_MIN_MAX_BYTES_PER_ACCOUNT, i64::MAX as u64),
        }
    }

    fn cutoff_ms(self, now: SystemTime) -> u64 {
        cutoff_ms(now, DAY * self.max_age_days)
    }
}

impl MarmotApp {
    pub fn audit_log_retention(&self) -> Result<AuditLogRetention, AppError> {
        Ok(self
            .shared_storage()?
            .audit_log_retention()?
            .map(|stored| AuditLogRetention {
                max_age_days: stored.max_age_days,
                max_bytes_per_account: stored.max_bytes_per_account,
            })
            .unwrap_or_default()
            .normalized())
    }

    /// Persist the retention policy, clamped as [`AuditLogRetention::normalized`]
    /// describes, and return what is stored. Runtime sweeps apply it.
    pub fn set_audit_log_retention(
        &self,
        retention: AuditLogRetention,
    ) -> Result<AuditLogRetention, AppError> {
        let retention = retention.normalized();
        self.shared_storage()?
            .set_audit_log_retention(StoredAuditLogRetention {
                max_age_days: retention.max_age_days,
                max_bytes_per_account: retention.max_bytes_per_account,
            })?;
        Ok(retention)
    }

    /// The policy a sweep enforces. An unreadable policy keeps files for the
    /// longest allowed age and skips the size budget.
    fn retention_policy(&self) -> Option<AuditLogRetention> {
        self.audit_log_retention().ok()
    }
}

fn cutoff_ms(now: SystemTime, max_age: Duration) -> u64 {
    now.duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .saturating_sub(max_age)
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

/// Exclusive-root startup only. This reads metadata and delivery cursors,
/// never audit payloads, and reads the policy only once some file could be
/// affected.
pub(crate) fn cleanup_expired_audit_logs(app: &MarmotApp) {
    let now = SystemTime::now();
    let mut cached = None;
    let mut policy = || *cached.get_or_insert_with(|| app.retention_policy());
    let mut failed = 0;
    scan_root(
        &app.inner.root,
        cutoff_ms(now, DAY),
        || false,
        |candidate| {
            let path = candidate.path;
            let cutoff = policy().unwrap_or_default().cutoff_ms(now);
            failed += usize::from(
                marmot_forensics::NoopRecorder
                    .expire_file_before(&path, cutoff, &mut |closed| Retire::Expire.source(closed))
                    .is_err(),
            );
            true
        },
    );
    scan_budgets(
        &app.inner.root,
        || policy().map(|policy| policy.max_bytes_per_account),
        || false,
        |path| {
            failed += usize::from(
                marmot_forensics::NoopRecorder
                    .expire_file_before(&path, u64::MAX, &mut |closed| Retire::Evict.source(closed))
                    .is_err(),
            );
            true
        },
    );
    report_failures(failed);
}

/// One installation-wide worker, independent of signed-in account workers.
/// Its scans have a size-one path queue and read metadata and delivery
/// cursors only. File mutations acquire storage admission for one file, never
/// across the directory walk.
#[derive(Clone)]
pub(crate) struct AuditRetentionWorker(Arc<WorkerOwner>);
struct WorkerOwner {
    app: MarmotApp,
    task: Mutex<Option<JoinHandle<()>>>,
    wake: Arc<Notify>,
    sweep_requested: Arc<AtomicBool>,
}
impl Drop for WorkerOwner {
    fn drop(&mut self) {
        if let Some(task) = self
            .task
            .get_mut()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            task.abort();
        }
    }
}
impl AuditRetentionWorker {
    pub(crate) fn new(app: MarmotApp) -> Self {
        Self(Arc::new(WorkerOwner {
            app,
            task: Mutex::new(None),
            wake: Arc::new(Notify::new()),
            sweep_requested: Arc::new(AtomicBool::new(false)),
        }))
    }
    pub(crate) fn start(&self, lifecycle: RuntimeLifecycle) {
        self.start_with_intervals(
            lifecycle,
            AUDIT_RETENTION_SWEEP_INTERVAL,
            AUDIT_BUDGET_CHECK_SPACING,
        );
    }

    /// Check size budgets soon: new segments were sealed, or a delivery pass
    /// made some evictable. Requests coalesce.
    pub(crate) fn request_budget_check(&self) {
        self.0.wake.notify_one();
    }

    /// Run a full age and budget sweep soon, after a policy change.
    pub(crate) fn request_sweep(&self) {
        self.0.sweep_requested.store(true, Ordering::Release);
        self.0.wake.notify_one();
    }

    fn start_with_intervals(
        &self,
        lifecycle: RuntimeLifecycle,
        period: Duration,
        spacing: Duration,
    ) {
        let mut task = self.0.task.lock().unwrap_or_else(|p| p.into_inner());
        if task.as_ref().is_some_and(|t| !t.is_finished()) || lifecycle.is_stopping() {
            return;
        }
        let app = self.0.app.clone();
        let wake = self.0.wake.clone();
        let sweep_requested = self.0.sweep_requested.clone();
        *task = Some(tokio::spawn(async move {
            let mut stopping = lifecycle.subscribe_shutdown();
            let mut tick = tokio::time::interval(period);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            tick.tick().await; // Exclusive open just swept; don't scan twice at launch.
            let mut expiry = AuditExpiryTracker::default();
            loop {
                let ticked = tokio::select! { biased;
                    _ = stopping.changed() => break,
                    _ = tick.tick() => true,
                    _ = wake.notified() => false,
                };
                let sweep = sweep_requested.swap(false, Ordering::AcqRel) || ticked;
                if lifecycle.is_stopping() || app.inner.storage_closed.load(Ordering::Acquire) {
                    break;
                }
                let policy = crate::blocking_app_task({
                    let app = app.clone();
                    move || Ok(app.retention_policy())
                })
                .await
                .ok()
                .flatten();
                if sweep {
                    let root = app.inner.root.clone();
                    let now = SystemTime::now();
                    let cutoff = policy.unwrap_or_default().cutoff_ms(now);
                    let observation = expiry.begin(&app.inner.product_analytics);
                    let Some(scan) = retire_scanned(
                        &app,
                        &lifecycle,
                        &mut stopping,
                        observation,
                        move |stopped, candidate| scan_root(&root, cutoff, stopped, candidate),
                        move |app, path| app.retire_audit_file(path, Retire::Expire, cutoff),
                    )
                    .await
                    else {
                        return;
                    };
                    let finished = SystemTime::now();
                    expiry.finish(
                        scan,
                        finished,
                        Instant::now(),
                        policy.filter(|_| finished >= now).map(|p| p.max_age_days),
                        cutoff,
                    );
                }
                if let Some(policy) = policy {
                    let root = app.inner.root.clone();
                    if retire_scanned(
                        &app,
                        &lifecycle,
                        &mut stopping,
                        None,
                        move |stopped, candidate| {
                            scan_budgets(
                                &root,
                                || Some(policy.max_bytes_per_account),
                                stopped,
                                |path| {
                                    candidate(AuditCandidate {
                                        path,
                                        modified_ms: None,
                                    })
                                },
                            );
                            ExpiryScan::default()
                        },
                        |app, path| app.retire_audit_file(path, Retire::Evict, u64::MAX),
                    )
                    .await
                    .is_none()
                    {
                        return;
                    }
                }
                tokio::select! { biased;
                    _ = stopping.changed() => break,
                    _ = tokio::time::sleep(spacing) => {}
                }
            }
        }));
    }
    pub(crate) async fn shutdown(&self) {
        let task = self.0.task.lock().unwrap_or_else(|p| p.into_inner()).take();
        if let Some(task) = task {
            task.abort();
            let _ = task.await;
        }
    }
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct DueSegment {
    modified_ms: u64,
    path: PathBuf,
}

struct AuditCandidate {
    path: PathBuf,
    // Only sealed segments participate in age health.
    modified_ms: Option<u64>,
}

#[derive(Default)]
struct ExpiryScan {
    future_sealed: bool,
    failures: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Retirement {
    Retired,
    Unchanged,
    Deferred,
}

#[derive(Default)]
struct AuditExpiryTracker {
    grant: Option<DiagnosticsPermit>,
    previous: Option<ExpiryBaseline>,
}

#[derive(Clone, Copy)]
struct EligibilityWindow {
    cutoff: u64,
    mono: Instant,
}

impl EligibilityWindow {
    fn age(self, modified_ms: u64, mono: Instant) -> Duration {
        // Time before the deadline cannot count, even if a later sleep
        // advances the wall clock while this segment waits behind another.
        let until_due = modified_ms.saturating_add(1).saturating_sub(self.cutoff);
        mono.saturating_duration_since(self.mono)
            .saturating_sub(Duration::from_millis(until_due))
    }
}

struct ExpiryBaseline {
    oldest: Option<DueSegment>,
    wall: SystemTime,
    mono: Instant,
    policy_days: u32,
    cutoff: u64,
    window: Option<EligibilityWindow>,
    oldest_age_floor: Duration,
    observed_oldest: Duration,
}

struct ExpiryObservation {
    permit: DiagnosticsPermit,
    telemetry: ProductRecorder,
    completed: u64,
    remaining: u64,
    oldest: Option<DueSegment>,
    deferred: bool,
    failed: bool,
}

impl AuditExpiryTracker {
    fn begin(&mut self, telemetry: &ProductRecorder) -> Option<ExpiryObservation> {
        let permit = telemetry.collection_permit()?;
        if !self.grant.as_ref().is_some_and(permit_valid) {
            self.previous = None;
        }
        self.grant = Some(permit.clone());
        Some(ExpiryObservation {
            permit,
            telemetry: telemetry.clone(),
            completed: 0,
            remaining: 0,
            oldest: None,
            deferred: false,
            failed: false,
        })
    }

    fn finish(
        &mut self,
        (scan, observation): (ExpiryScan, Option<ExpiryObservation>),
        wall: SystemTime,
        mono: Instant,
        policy_days: Option<u32>,
        cutoff: u64,
    ) {
        let Some(observation) = observation.filter(|o| permit_valid(&o.permit)) else {
            self.previous = None;
            return;
        };
        let previous = self.previous.take();
        let mut age = None;
        let mut observed_oldest = Duration::ZERO;
        let mut completion_progress = observation.completed > 0;
        let mut oldest_advanced = false;
        let failure = scan.failures > 0 || observation.failed;
        if let Some(policy_days) = policy_days.filter(|_| scan.failures == 0) {
            let mut window = EligibilityWindow { cutoff, mono };
            let comparable = previous.as_ref().and_then(|before| {
                let wall_elapsed = wall.duration_since(before.wall).ok()?;
                let elapsed = mono.checked_duration_since(before.mono)?;
                (policy_days == before.policy_days
                    && cutoff >= before.cutoff
                    // Sleep can pause the monotonic clock. Only awake time counts.
                    && elapsed <= wall_elapsed.saturating_add(AUDIT_EXPIRY_CLOCK_TOLERANCE)
                    && elapsed <= AUDIT_EXPIRY_STALL_AGE)
                    .then_some((before, elapsed))
            });
            if let Some((before, elapsed)) = comparable
                && let Some(oldest) = observation.oldest.as_ref()
            {
                let same_oldest = before.oldest.as_ref() == Some(oldest);
                if let Some(previous) = before.oldest.as_ref() {
                    let moved_forward = oldest > previous;
                    completion_progress &= moved_forward;
                    oldest_advanced = moved_forward && !observation.deferred;
                }
                if same_oldest || oldest_advanced {
                    window = before.window.unwrap_or(window);
                }
                if same_oldest {
                    observed_oldest = before.observed_oldest.saturating_add(elapsed);
                    age = Some(before.oldest_age_floor.saturating_add(elapsed));
                } else if before.window.is_some() && before.cutoff <= oldest.modified_ms {
                    age = Some(
                        EligibilityWindow {
                            cutoff: before.cutoff,
                            mono: before.mono,
                        }
                        .age(oldest.modified_ms, mono),
                    );
                } else if oldest_advanced && before.window.is_some() {
                    age = Some(window.age(oldest.modified_ms, mono).max(elapsed));
                }
            }
            self.previous = Some(ExpiryBaseline {
                // A held successor's release time before the next sweep is unknown.
                window: (!observation.deferred
                    && (observation.oldest.is_some() || scan.future_sealed))
                    .then_some(window),
                oldest: observation.oldest,
                wall,
                mono,
                policy_days,
                cutoff,
                oldest_age_floor: age.unwrap_or_default(),
                observed_oldest,
            });
        }
        let state = if observed_oldest >= AUDIT_EXPIRY_STALL_AGE {
            if failure {
                MaintenanceHealthState::StalledWithFailure
            } else {
                MaintenanceHealthState::Stalled
            }
        } else if failure {
            MaintenanceHealthState::Failure
        } else if policy_days.is_none() {
            MaintenanceHealthState::Unknown
        } else if oldest_advanced || completion_progress {
            MaintenanceHealthState::Advancing
        } else if age.is_some() {
            MaintenanceHealthState::Due
        } else if observation.remaining > 0 {
            MaintenanceHealthState::Unknown
        } else if scan.future_sealed || observation.deferred {
            MaintenanceHealthState::Deferred
        } else {
            MaintenanceHealthState::Empty
        };
        observation.telemetry.record_audit_expiry_health(
            &observation.permit,
            MaintenanceHealth {
                state,
                oldest_due_age: age,
                remaining_due: observation.remaining,
                completed: observation.completed,
            },
        );
    }
}

impl ExpiryObservation {
    fn record(
        &mut self,
        path: PathBuf,
        modified_ms: u64,
        outcome: &Result<Retirement, AppError>,
        duration: Duration,
    ) {
        let attempt = match outcome {
            Ok(Retirement::Retired) => {
                self.completed = self.completed.saturating_add(1);
                AuditExpiryOutcome::Success
            }
            Ok(Retirement::Deferred) => {
                self.deferred = true;
                AuditExpiryOutcome::Deferred
            }
            Ok(Retirement::Unchanged) | Err(_) => {
                self.remaining = self.remaining.saturating_add(1);
                let segment = DueSegment { modified_ms, path };
                if self.oldest.as_ref().is_none_or(|oldest| segment < *oldest) {
                    self.oldest = Some(segment);
                }
                if outcome.is_err() {
                    self.failed = true;
                    AuditExpiryOutcome::Failure
                } else {
                    AuditExpiryOutcome::Success
                }
            }
        };
        self.telemetry
            .record_audit_expiry_attempt(&self.permit, duration, attempt);
    }
}

fn retention_stopped(app: &MarmotApp, lifecycle: &RuntimeLifecycle) -> bool {
    lifecycle.is_stopping() || app.inner.storage_closed.load(Ordering::Acquire)
}

/// Retire each candidate the metadata scan yields, one file at a time.
/// Returns `None` when the worker must stop.
async fn retire_scanned(
    app: &MarmotApp,
    lifecycle: &RuntimeLifecycle,
    stopping: &mut watch::Receiver<bool>,
    mut observation: Option<ExpiryObservation>,
    scan: impl FnOnce(&dyn Fn() -> bool, &mut dyn FnMut(AuditCandidate) -> bool) -> ExpiryScan
    + Send
    + 'static,
    retire: impl Fn(&MarmotApp, &Path) -> Result<Retirement, AppError> + Clone + Send + 'static,
) -> Option<(ExpiryScan, Option<ExpiryObservation>)> {
    let (sender, mut candidates) = mpsc::channel(1);
    let mut lost_candidates = 0;
    let scanner_lifecycle = lifecycle.clone();
    // The scanner holds no app, recorder, database or storage guard.
    let scanner = tokio::task::spawn_blocking(move || {
        scan(&|| scanner_lifecycle.is_stopping(), &mut |candidate| {
            sender.blocking_send(candidate).is_ok()
        })
    });
    loop {
        let candidate = tokio::select! { biased;
            _ = stopping.changed() => return None,
            candidate = candidates.recv() => match candidate { Some(candidate) => candidate, None => break },
        };
        if retention_stopped(app, lifecycle) {
            return None;
        }
        let candidate_app = app.clone();
        let candidate_lifecycle = lifecycle.clone();
        let retire = retire.clone();
        let time_attempt = observation.is_some() && candidate.modified_ms.is_some();
        // Time the local retirement inside the blocking task, excluding pool admission.
        let result = crate::blocking_app_task(move || {
            if retention_stopped(&candidate_app, &candidate_lifecycle) {
                return Ok(None);
            }
            let started = time_attempt.then(Instant::now);
            let result = retire(&candidate_app, &candidate.path);
            Ok(Some((
                candidate,
                result,
                started.map(|start| start.elapsed()),
            )))
        })
        .await;
        if retention_stopped(app, lifecycle) {
            return None;
        }
        match result {
            Ok(None) => return None,
            Ok(Some((candidate, result, duration))) => {
                report_failures(usize::from(result.is_err()));
                if let (Some(observation), Some(modified_ms), Some(duration)) =
                    (&mut observation, candidate.modified_ms, duration)
                {
                    observation.record(candidate.path, modified_ms, &result, duration);
                }
            }
            Err(_) => {
                report_failures(1);
                lost_candidates += 1;
            }
        }
    }
    let mut scan = scanner.await.unwrap_or_else(|_| {
        report_failures(1);
        ExpiryScan {
            failures: 1,
            ..ExpiryScan::default()
        }
    });
    scan.failures += lost_candidates;
    // The scanner can see the shutdown latch before the watch notification.
    (!retention_stopped(app, lifecycle)).then_some((scan, observation))
}

/// How retention removes one file.
#[derive(Clone, Copy, Debug)]
enum Retire {
    /// Past the maximum age: remove it, recording undelivered data as a gap.
    Expire,
    /// Over the size budget: remove it only if no cursor still owes it.
    Evict,
}

impl Retire {
    fn source(self, path: &Path) -> io::Result<bool> {
        if path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.contains("-v5"))
        {
            let state = path
                .parent()
                .expect("account directory")
                .join(DELIVERY_STATE_DIR);
            return match self {
                Retire::Expire => {
                    marmot_forensics::local_delivery::expire_closed_source(path, &state)
                }
                Retire::Evict => {
                    marmot_forensics::local_delivery::evict_delivered_source(path, &state)
                }
            };
        }
        // v4 files have no delivery cursor.
        match fs::remove_file(path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }
}

impl MarmotApp {
    /// Age expiry under the stored policy, as a runtime sweep applies it.
    #[cfg(test)]
    pub(crate) fn expire_audit_file(&self, path: &Path) -> Result<bool, AppError> {
        let cutoff = self
            .retention_policy()
            .unwrap_or_default()
            .cutoff_ms(SystemTime::now());
        self.retire_audit_file(path, Retire::Expire, cutoff)
            .map(|retirement| retirement == Retirement::Retired)
    }

    /// Retire one file last modified before `cutoff` (milliseconds since the
    /// epoch; `u64::MAX` for any age).
    fn retire_audit_file(
        &self,
        path: &Path,
        retire: Retire,
        cutoff: u64,
    ) -> Result<Retirement, AppError> {
        let _storage = self.begin_storage_open("audit retention")?;
        let Some(account) = path.parent() else {
            return Ok(Retirement::Deferred);
        };
        let Some(container) = account.parent() else {
            return Ok(Retirement::Deferred);
        };
        for directory in [container, account] {
            match fs::symlink_metadata(directory) {
                Ok(metadata) if metadata.is_dir() => {}
                Ok(_) => return Ok(Retirement::Deferred),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    return Ok(Retirement::Deferred);
                }
                Err(error) => return Err(error.into()),
            }
        }
        if !is_expired(path, cutoff)? {
            return Ok(Retirement::Deferred);
        }
        // AccountHome may use /var while recorders use /private/var. Reject
        // links at the mutable levels first, then normalize both sides of
        // the writer-path comparison so expiry cannot orphan a live inode.
        let root = fs::canonicalize(&self.inner.root)?;
        let container = fs::canonicalize(container)?;
        let accounts = root.join("accounts");
        if container != accounts && container != root.join(".wipe-tombstones") {
            return Ok(Retirement::Deferred);
        }
        let path = match fs::canonicalize(path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(Retirement::Deferred);
            }
            other => other?,
        };
        let label = account.file_name().and_then(|s| s.to_str());
        let slot = if container == accounts {
            label.map(|label| self.audit_recorder_slot(label))
        } else {
            None
        };
        // An opener holding this slot may still need storage admission.
        // Never wait on it while holding a lifecycle reader: a queued close
        // would otherwise block that opener's next read and deadlock all three.
        let registration = match slot.as_ref().map(|slot| slot.try_lock()) {
            Some(Ok(guard)) => Some(guard),
            Some(Err(std::sync::TryLockError::Poisoned(error))) => Some(error.into_inner()),
            Some(Err(std::sync::TryLockError::WouldBlock)) => return Ok(Retirement::Deferred),
            None => None,
        };
        let recorder = registration
            .as_ref()
            .and_then(|registration| registration.as_ref())
            .and_then(|weak| weak.upgrade());
        let directory = path.parent().expect("validated account directory");
        let mut expire = |closed: &Path| {
            let source = marmot_forensics::local_delivery::source_identity(closed)?;
            self.inner
                .audit_export_lifecycle
                .mutate_source(directory, source, || retire.source(closed))
        };
        let retired = match recorder {
            Some(recorder) => recorder.expire_file_before(&path, cutoff, &mut expire)?,
            None => {
                marmot_forensics::NoopRecorder.expire_file_before(&path, cutoff, &mut expire)?
            }
        };
        Ok(if retired {
            Retirement::Retired
        } else if matches!(retire, Retire::Expire) && !is_expired(&path, cutoff)? {
            Retirement::Deferred
        } else {
            Retirement::Unchanged
        })
    }
}

/// Each account's oldest sealed segments, beyond its size budget, that no
/// delivery cursor still owes. Reads metadata and cursors, never payloads,
/// and reads the budget only for an account above the smallest allowed one.
fn scan_budgets(
    root: &Path,
    mut budget: impl FnMut() -> Option<u64>,
    stopped: impl Fn() -> bool,
    mut candidate: impl FnMut(PathBuf) -> bool,
) {
    let container = root.join("accounts");
    let entries = match fs::symlink_metadata(&container) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return,
        Ok(m) if m.is_dir() => fs::read_dir(&container),
        _ => Err(io::Error::other("unexpected audit container")),
    };
    let Ok(entries) = entries else {
        report_failures(1);
        return;
    };
    let mut failed = 0;
    for entry in entries {
        if stopped() {
            break;
        }
        let result = (|| {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                return Ok(true);
            }
            for path in over_budget(&entry.path(), &mut budget)? {
                if stopped() || !candidate(path) {
                    return Ok(false);
                }
            }
            Ok::<_, io::Error>(true)
        })();
        match result {
            Ok(false) => break,
            Err(_) => failed += 1,
            _ => {}
        }
    }
    report_failures(failed);
}

fn over_budget(
    account: &Path,
    budget: &mut impl FnMut() -> Option<u64>,
) -> io::Result<Vec<PathBuf>> {
    let mut total = 0u64;
    let mut segments = Vec::new();
    for entry in fs::read_dir(account)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str().filter(|name| is_retained_audit_file(name)) else {
            continue;
        };
        let metadata = match fs::symlink_metadata(entry.path()) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            other => other?,
        };
        if !metadata.is_file() {
            continue;
        }
        total = total.saturating_add(metadata.len());
        // Active files are live or tiny; only sealed segments are evicted.
        if name.contains("-seg") {
            segments.push((metadata.modified()?, entry.path(), metadata.len()));
        }
    }
    if total <= AUDIT_LOG_MIN_MAX_BYTES_PER_ACCOUNT {
        return Ok(Vec::new());
    }
    let Some(limit) = budget().filter(|limit| total > *limit) else {
        return Ok(Vec::new());
    };
    let cursor = DeliveryCursorView::load(&account.join(DELIVERY_STATE_DIR))?;
    segments.sort();
    let mut evict = Vec::new();
    for (_, path, len) in segments {
        if total <= limit {
            break;
        }
        match cursor.source_delivery(&path) {
            Ok(SourceDelivery::Delivered | SourceDelivery::Untracked) => {
                total -= len;
                evict.push(path);
            }
            Ok(SourceDelivery::Undelivered) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(evict)
}

fn scan_root(
    root: &Path,
    cutoff: u64,
    stopped: impl Fn() -> bool,
    mut candidate: impl FnMut(AuditCandidate) -> bool,
) -> ExpiryScan {
    let mut scan = ExpiryScan::default();
    'containers: for name in ["accounts", ".wipe-tombstones"] {
        if stopped() {
            break;
        }
        let container = root.join(name);
        match fs::symlink_metadata(&container) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Ok(m) if m.is_dir() => {}
            _ => {
                scan.failures += 1;
                continue;
            }
        };
        let entries = match fs::read_dir(&container) {
            Ok(e) => e,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => {
                scan.failures += 1;
                continue;
            }
        };
        for entry in entries {
            if stopped() {
                break;
            }
            let result = (|| {
                let entry = entry?;
                if entry.file_type()?.is_dir() {
                    let mut accepting = true;
                    scan_expired(
                        &entry.path(),
                        cutoff,
                        &stopped,
                        &mut scan,
                        |candidate_file| {
                            accepting = candidate(candidate_file);
                            accepting
                        },
                    )?;
                    if !accepting {
                        return Ok(false);
                    }
                }
                Ok::<_, io::Error>(true)
            })();
            match result {
                Ok(false) => break 'containers,
                // A wipe can move the account after read_dir yields its entry.
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(_) => scan.failures += 1,
                _ => {}
            }
        }
    }
    report_failures(scan.failures);
    scan
}

fn scan_expired(
    account: &Path,
    cutoff: u64,
    stopped: impl Fn() -> bool,
    scan: &mut ExpiryScan,
    mut candidate: impl FnMut(AuditCandidate) -> bool,
) -> io::Result<()> {
    if !fs::symlink_metadata(account)?.is_dir() {
        return Err(io::Error::other("unexpected audit directory"));
    }
    for entry in fs::read_dir(account)? {
        if stopped() {
            break;
        }
        let result = (|| {
            let path = entry?.path();
            let Some(modified_ms) = audit_modified_ms(&path)? else {
                return Ok::<_, io::Error>(true);
            };
            let sealed = path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.contains("-seg"));
            if modified_ms >= cutoff {
                scan.future_sealed |= sealed;
                return Ok(true);
            }
            Ok(candidate(AuditCandidate {
                path,
                modified_ms: sealed.then_some(modified_ms),
            }))
        })();
        match result {
            Ok(false) => break,
            Err(_) => scan.failures += 1,
            _ => {}
        }
    }
    Ok(())
}

fn is_expired(path: &Path, cutoff: u64) -> io::Result<bool> {
    Ok(audit_modified_ms(path)?.is_some_and(|modified_ms| modified_ms < cutoff))
}

fn audit_modified_ms(path: &Path) -> io::Result<Option<u64>> {
    if !path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(is_retained_audit_file)
    {
        return Ok(None);
    }
    let metadata = match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        other => other?,
    };
    if !metadata.is_file() {
        return Ok(None);
    }
    Ok(Some(
        metadata
            .modified()?
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
            .try_into()
            .unwrap_or(u64::MAX),
    ))
}

fn report_failures(failed: usize) {
    if failed > 0 {
        tracing::warn!(target: "marmot_app::audit_log", method = "expire_audit_logs",
        failed, "audit retention incomplete; will retry on next sweep or open");
    }
}

fn is_retained_audit_file(name: &str) -> bool {
    let Some(stem) = name
        .strip_prefix("audit-")
        .and_then(|s| s.strip_suffix(".jsonl"))
    else {
        return false;
    };
    let stem = if let Some((base, index)) = stem.rsplit_once("-seg") {
        if index.len() < 6
            || !index.bytes().all(|b| b.is_ascii_digit())
            || index.parse::<u32>().is_err()
        {
            return false;
        }
        base
    } else {
        stem
    };
    let Some(id) = stem
        .strip_suffix("-v4")
        .or_else(|| stem.strip_suffix("-v5"))
    else {
        return false;
    };
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

// Keep private sweep access without exposing the worker's internal types
// to the rest of the crate. The diagnostics test filter selects this module.
#[cfg(all(test, feature = "product-analytics-export"))]
#[path = "../observability_tests/audit_expiry.rs"]
#[expect(
    clippy::disallowed_methods,
    reason = "fixtures create audit files under temporary directories"
)]
mod observability_tests;

#[cfg(test)]
#[expect(
    clippy::disallowed_methods,
    reason = "test fixtures create files, directories and sockets under temporary directories"
)]
mod tests {
    use super::*;
    pub(super) fn age(path: &Path, time: SystemTime) {
        fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_times(fs::FileTimes::new().set_modified(time))
            .unwrap();
    }
    #[test]
    fn audit_expiry_scan_follows_an_account_moved_during_enumeration() {
        let root = tempfile::tempdir().unwrap();
        let account = root.path().join("accounts/active");
        let moved = root.path().join(".wipe-tombstones/remnant");
        fs::create_dir_all(&account).unwrap();
        fs::create_dir_all(moved.parent().unwrap()).unwrap();
        let name = format!("audit-{}-v4-seg000001.jsonl", "a".repeat(32));
        fs::write(account.join(&name), b"expired").unwrap();
        let polls = std::cell::Cell::new(0);
        let mut files = Vec::new();
        let scan = scan_root(
            root.path(),
            u64::MAX,
            || {
                // The first entry has been read but its directory is not open yet.
                if polls.replace(polls.get() + 1) == 1 {
                    fs::rename(&account, &moved).unwrap();
                }
                false
            },
            |candidate| {
                files.push(candidate.path);
                true
            },
        );
        assert_eq!(files, [moved.join(name)]);
        assert_eq!(scan.failures, 0);
    }

    #[test]
    fn audit_retention_cleans_dormant_accounts_and_wipe_remnants_on_exclusive_open() {
        let root = tempfile::tempdir().unwrap();
        let home = marmot_account::AccountHome::open(root.path());
        home.create_account("alice").unwrap();
        let account = home.account_dir("alice");
        let old = format!("audit-{}-v4-seg000001.jsonl", "a".repeat(32));
        let recent = format!("audit-{}-v5.jsonl", "b".repeat(32));
        fs::write(account.join(&old), b"old unreadable payload").unwrap();
        age(&account.join(&old), UNIX_EPOCH);
        fs::write(account.join(&recent), b"recent").unwrap();
        fs::write(account.join("audit-key-reveal.jsonl"), b"security").unwrap();
        age(&account.join("audit-key-reveal.jsonl"), UNIX_EPOCH);
        let tombstone = root.path().join(".wipe-tombstones/remnant");
        fs::create_dir_all(&tombstone).unwrap();
        fs::write(tombstone.join(&old), b"old").unwrap();
        age(&tombstone.join(&old), UNIX_EPOCH);
        let app = MarmotApp::try_with_relays_and_account_home_and_config(
            root.path(),
            Vec::new(),
            home,
            crate::MarmotAppConfig::white_noise(),
        )
        .unwrap();
        assert!(!app.audit_log_settings().unwrap().enabled);
        assert!(!account.join(&old).exists());
        assert!(!tombstone.join(&old).exists());
        assert_eq!(fs::read(account.join(recent)).unwrap(), b"recent");
        assert!(account.join("audit-key-reveal.jsonl").exists());
    }
    #[test]
    fn audit_retention_keeps_boundary_and_fences_only_expired_candidates() {
        let root = tempfile::tempdir().unwrap();
        let home = marmot_account::AccountHome::open(root.path());
        let account = home.create_account("alice").unwrap();
        let app = MarmotApp::with_relays_and_account_home(root.path(), Vec::new(), home);
        let path = app
            .account_dir("alice")
            .join(format!("audit-{}-v4.jsonl", "a".repeat(32)));
        fs::write(&path, b"old").unwrap();
        age(&path, UNIX_EPOCH + Duration::from_millis(100));
        assert!(!is_expired(&path, 100).unwrap());
        assert!(is_expired(&path, 101).unwrap());
        age(&path, SystemTime::now());
        let attempt = app
            .inner
            .audit_export_lifecycle
            .reserve(
                &account.account_id_hex,
                "test",
                &fs::canonicalize(app.account_dir("alice")).unwrap(),
            )
            .unwrap();

        app.inner.audit_export_lifecycle.prepared_source(
            &attempt,
            marmot_forensics::local_delivery::source_identity(&path).unwrap(),
        );
        assert!(!app.expire_audit_file(&path).unwrap());
        assert!(
            app.inner
                .audit_export_lifecycle
                .admit(&attempt, || ())
                .is_some()
        );
        age(&path, UNIX_EPOCH);
        assert!(app.expire_audit_file(&path).unwrap());
        assert!(
            app.inner
                .audit_export_lifecycle
                .admit(&attempt, || ())
                .is_none()
        );
        app.close_storage().unwrap();
        assert!(app.expire_audit_file(&path).is_err());
    }
    #[test]
    fn audit_retention_policy_is_clamped_persisted_and_sets_the_age_cutoff() {
        let root = tempfile::tempdir().unwrap();
        let home = marmot_account::AccountHome::open(root.path());
        home.create_account("alice").unwrap();
        let app = MarmotApp::with_relays_and_account_home(root.path(), Vec::new(), home);
        assert_eq!(
            app.audit_log_retention().unwrap(),
            AuditLogRetention {
                max_age_days: 30,
                max_bytes_per_account: 256 << 20,
            }
        );
        let clamped = |max_age_days, max_bytes_per_account| {
            app.set_audit_log_retention(AuditLogRetention {
                max_age_days,
                max_bytes_per_account,
            })
            .unwrap()
        };
        assert_eq!(
            clamped(0, 1),
            AuditLogRetention {
                max_age_days: 1,
                max_bytes_per_account: 16 << 20
            }
        );
        let largest = clamped(45, u64::MAX);
        assert_eq!(
            (largest.max_age_days, largest.max_bytes_per_account),
            (30, i64::MAX as u64)
        );
        assert_eq!(app.audit_log_retention().unwrap(), largest);
        let stored = clamped(2, 1 << 40);
        let reopened = MarmotApp::with_relays_and_account_home(
            root.path(),
            Vec::new(),
            marmot_account::AccountHome::open(root.path()),
        );
        assert_eq!(reopened.audit_log_retention().unwrap(), stored);

        let file = |name: &str, days_old: u64| {
            let path = app
                .account_dir("alice")
                .join(format!("audit-{}-v4.jsonl", name.repeat(32)));
            fs::write(&path, b"row").unwrap();
            age(&path, SystemTime::now() - DAY * days_old as u32);
            path
        };
        let (expired, kept) = (file("a", 3), file("b", 1));
        assert!(app.expire_audit_file(&expired).unwrap());
        assert!(!app.expire_audit_file(&kept).unwrap());
        assert!(!expired.exists() && kept.exists());
    }

    /// Deliver every record the account's v5 cursor can see.
    fn deliver_all(active: &Path) {
        use marmot_forensics::local_delivery::{LocalAuditDelivery, Preparation, ReceiverResult};
        let state = active.with_file_name(DELIVERY_STATE_DIR);
        let mut delivery = LocalAuditDelivery::open(active, state, "receiver").unwrap();
        while let Preparation::Batch(batch) = delivery.prepare_once().unwrap() {
            delivery
                .finish(&batch.token, ReceiverResult::Complete)
                .unwrap();
        }
    }

    #[test]
    fn audit_size_budget_evicts_delivered_and_untracked_oldest_first_and_keeps_owed_data() {
        let root = tempfile::tempdir().unwrap();
        let home = marmot_account::AccountHome::open(root.path());
        home.create_account("alice").unwrap();
        home.create_account("bob").unwrap();
        let app = MarmotApp::with_relays_and_account_home(root.path(), Vec::new(), home);
        let recorder = app.build_audit_recorder("alice", true);
        recorder.record(marmot_forensics::AuditRecord::new(
            None,
            marmot_forensics::AuditEventKind::SendEntry {
                intent_kind: "delivered".into(),
            },
        ));
        let active = recorder.audit_log_path().unwrap();
        drop(recorder);
        let stem = active
            .to_str()
            .unwrap()
            .strip_suffix(".jsonl")
            .unwrap()
            .to_owned();
        let mut minute = 0;
        let mut file = |path: PathBuf, bytes: Option<&[u8]>| {
            match bytes {
                Some(bytes) => fs::write(&path, bytes).unwrap(),
                // Sparse: counted at its length without using the disk.
                None => fs::File::create(&path).unwrap().set_len(6 << 20).unwrap(),
            }
            minute += 1;
            age(&path, UNIX_EPOCH + Duration::from_secs(60 * minute));
            path
        };
        let rows = fs::read(&active).unwrap();
        let delivered: Vec<_> = (1..=2)
            .map(|index| {
                file(
                    PathBuf::from(format!("{stem}-seg{index:06}.jsonl")),
                    Some(&rows),
                )
            })
            .collect();
        deliver_all(&active);
        let owed = file(
            PathBuf::from(format!("{stem}-seg000003.jsonl")),
            Some(&rows),
        );
        let alice = app.account_dir("alice");
        let bob = app.account_dir("bob");
        let v4: Vec<_> = (1..=3)
            .map(|index| {
                file(
                    alice.join(format!("audit-{}-v4-seg{index:06}.jsonl", "b".repeat(32))),
                    None,
                )
            })
            .collect();
        // Bob never configured v5 delivery: nothing will upload his files.
        let untracked: Vec<_> = (1..=3)
            .map(|index| {
                file(
                    bob.join(format!("audit-{}-v5-seg{index:06}.jsonl", "c".repeat(32))),
                    None,
                )
            })
            .collect();

        scan_budgets(
            root.path(),
            || Some(16 << 20),
            || false,
            |path| {
                assert!(
                    app.retire_audit_file(&path, Retire::Evict, u64::MAX)
                        .unwrap()
                        == Retirement::Retired
                );
                true
            },
        );
        let present = |paths: &[&PathBuf]| paths.iter().map(|p| p.exists()).collect::<Vec<_>>();
        // Alice sheds both delivered segments, skips the one her cursor still
        // owes, and stops once the oldest v4 segment brings her under 16 MiB.
        assert_eq!(
            present(&[&delivered[0], &delivered[1], &owed, &v4[0], &v4[1], &v4[2]]),
            [false, false, true, false, true, true]
        );
        assert_eq!(
            present(&[&untracked[0], &untracked[1], &untracked[2]]),
            [false, true, true]
        );
        assert!(active.exists());
    }

    #[cfg(unix)]
    #[test]
    fn audit_retention_never_follows_links_or_removes_custom_names() {
        let root = tempfile::tempdir().unwrap();
        let external = tempfile::tempdir().unwrap();
        let name = format!("audit-{}-v5.jsonl", "a".repeat(32));
        let target = external.path().join(&name);
        fs::write(&target, b"keep").unwrap();
        age(&target, UNIX_EPOCH);
        fs::create_dir_all(root.path().join("accounts/real")).unwrap();
        let directory_link = root.path().join("accounts/linked");
        let file_link = root.path().join("accounts/real").join(&name);
        std::os::unix::fs::symlink(external.path(), &directory_link).unwrap();
        std::os::unix::fs::symlink(&target, &file_link).unwrap();
        let custom = root.path().join("accounts/real/audit-custom.jsonl");
        fs::write(&custom, b"keep").unwrap();
        age(&custom, UNIX_EPOCH);
        let home = marmot_account::AccountHome::open(root.path());
        let app = MarmotApp::with_relays_and_account_home(root.path(), Vec::new(), home);
        let victim = root
            .path()
            .join("accounts/real")
            .join(format!("audit-{}-v5.jsonl", "b".repeat(32)));
        fs::write(&victim, b"old").unwrap();
        age(&victim, UNIX_EPOCH);
        cleanup_expired_audit_logs(&app);
        assert!(!victim.exists());
        assert_eq!(fs::read_link(directory_link).unwrap(), external.path());
        assert_eq!(fs::read_link(file_link).unwrap(), target);
        assert_eq!(fs::read(target).unwrap(), b"keep");
        assert_eq!(fs::read(custom).unwrap(), b"keep");
    }
    #[test]
    fn audit_retention_protects_live_files_without_keeping_recorders_alive() {
        let root = tempfile::tempdir().unwrap();
        let home = marmot_account::AccountHome::open(root.path());
        home.create_account("alice").unwrap();
        let app = MarmotApp::with_relays_and_account_home(root.path(), Vec::new(), home);
        let slot = app.audit_recorder_slot("alice");
        let recorder = marmot_forensics::SharedRecorder::new(
            app.open_audit_recorder("alice", &app.member_id("alice").unwrap())
                .unwrap(),
        );
        *slot.lock().unwrap() = Some(recorder.downgrade());
        let active = recorder.audit_log_path().unwrap();
        age(&active, UNIX_EPOCH);
        assert!(app.expire_audit_file(&active).unwrap());
        assert_eq!(fs::metadata(&active).unwrap().len(), 0);
        age(&active, UNIX_EPOCH);
        let listed = app.account_dir("alice").join(active.file_name().unwrap());
        assert!(!app.expire_audit_file(&listed).unwrap());
        let old = app
            .account_dir("alice")
            .join(format!("audit-{}-v4-seg000001.jsonl", "b".repeat(32)));
        fs::write(&old, b"expired").unwrap();
        age(&old, UNIX_EPOCH);
        assert!(app.expire_audit_file(&old).unwrap());
        drop(recorder);
        assert!(slot.lock().unwrap().as_ref().unwrap().upgrade().is_none());
        assert!(app.expire_audit_file(&active).unwrap());
    }

    #[cfg(feature = "test-policy-overrides")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn audit_retention_background_sweeps_new_dormant_and_failed_wipe_directories_and_stops() {
        let root = tempfile::tempdir().unwrap();
        let home = marmot_account::AccountHome::open(root.path());
        let app = MarmotApp::with_relays_and_account_home(root.path(), Vec::new(), home);
        let lifecycle = crate::runtime::RuntimeSharedServices::default().lifecycle();
        let worker = AuditRetentionWorker::new(app.clone());
        worker.start_with_intervals(
            lifecycle.clone(),
            Duration::from_millis(10),
            Duration::from_millis(10),
        );
        let mut files = Vec::new();
        for container in ["accounts", ".wipe-tombstones"] {
            let account = root.path().join(container).join("late-dormant");
            fs::create_dir_all(&account).unwrap();
            let path = account.join(format!("audit-{}-v5.jsonl", "a".repeat(32)));
            fs::write(&path, b"old").unwrap();
            age(&path, UNIX_EPOCH);
            files.push(path);
        }
        tokio::time::timeout(Duration::from_secs(3), async {
            while files.iter().any(|p| p.exists()) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let task = worker
            .0
            .task
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .abort_handle();
        assert!(!task.is_finished());
        worker.shutdown().await;
        assert!(task.is_finished());
        fs::write(&files[0], b"old").unwrap();
        age(&files[0], UNIX_EPOCH);
        worker.request_sweep();
        assert!(files[0].exists());
        assert!(app.expire_audit_file(&files[0]).unwrap());
        app.close_storage().unwrap();
    }

    #[cfg(feature = "test-policy-overrides")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn audit_size_budget_runs_on_request_between_hourly_sweeps() {
        let root = tempfile::tempdir().unwrap();
        let home = marmot_account::AccountHome::open(root.path());
        home.create_account("alice").unwrap();
        let app = MarmotApp::with_relays_and_account_home(root.path(), Vec::new(), home);
        app.set_audit_log_retention(AuditLogRetention {
            max_age_days: 30,
            max_bytes_per_account: 16 << 20,
        })
        .unwrap();
        let segments: Vec<_> = (1..=3)
            .map(|index| {
                let path = app
                    .account_dir("alice")
                    .join(format!("audit-{}-v5-seg{index:06}.jsonl", "a".repeat(32)));
                fs::File::create(&path).unwrap().set_len(6 << 20).unwrap();
                age(&path, UNIX_EPOCH + Duration::from_secs(index));
                path
            })
            .collect();
        let lifecycle = crate::runtime::RuntimeSharedServices::default().lifecycle();
        let worker = AuditRetentionWorker::new(app.clone());
        worker.start_with_intervals(
            lifecycle.clone(),
            Duration::from_secs(3600),
            Duration::from_millis(10),
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(segments[0].exists());
        worker.request_budget_check();
        tokio::time::timeout(Duration::from_secs(3), async {
            while segments[0].exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(segments[1].exists() && segments[2].exists());
        lifecycle.begin_shutdown();
        worker.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn audit_retention_scanner_cancels_when_its_bounded_queue_closes() {
        let root = tempfile::tempdir().unwrap();
        let account = root.path().join("accounts/alice");
        fs::create_dir_all(&account).unwrap();
        for index in 0..100 {
            let path = account.join(format!("audit-{}-v5-seg{index:06}.jsonl", "a".repeat(32)));
            fs::write(&path, b"old").unwrap();
            age(&path, UNIX_EPOCH);
        }
        let (sender, mut receiver) = mpsc::channel(1);
        let scan_root_path = root.path().to_owned();
        let scanner = tokio::task::spawn_blocking(move || {
            let mut closed = false;
            scan_root(
                &scan_root_path,
                u64::MAX,
                || false,
                |path| {
                    assert!(!closed, "enumeration continued after the receiver closed");
                    closed = sender.blocking_send(path).is_err();
                    !closed
                },
            );
            assert!(closed);
        });
        receiver.recv().await.unwrap();
        drop(receiver);
        tokio::time::timeout(Duration::from_secs(3), scanner)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(fs::read_dir(account).unwrap().count(), 100); // Scanner never deletes.
    }
    #[test]
    fn audit_retention_defers_a_candidate_while_its_account_is_opening() {
        let root = tempfile::tempdir().unwrap();
        let home = marmot_account::AccountHome::open(root.path());
        home.create_account("alice").unwrap();
        let app = MarmotApp::with_relays_and_account_home(root.path(), Vec::new(), home);
        let path = app
            .account_dir("alice")
            .join(format!("audit-{}-v5-seg000001.jsonl", "a".repeat(32)));
        fs::write(&path, b"old").unwrap();
        age(&path, UNIX_EPOCH);
        let slot = app.audit_recorder_slot("alice");
        let opening = slot.lock().unwrap();
        assert!(!app.expire_audit_file(&path).unwrap());
        assert!(path.exists());
        drop(opening);
        assert!(app.expire_audit_file(&path).unwrap());
    }
    #[test]
    fn audit_retention_does_not_cancel_other_sources_or_accounts() {
        let root = tempfile::tempdir().unwrap();
        let home = marmot_account::AccountHome::open(root.path());
        let alice = home.create_account("alice").unwrap();
        let bob = home.create_account("bob").unwrap();
        let app = MarmotApp::with_relays_and_account_home(root.path(), Vec::new(), home);
        let alice_dir = fs::canonicalize(app.account_dir("alice")).unwrap();
        let bob_dir = fs::canonicalize(app.account_dir("bob")).unwrap();
        let alice_attempt = app
            .inner
            .audit_export_lifecycle
            .reserve(&alice.account_id_hex, "receiver", &alice_dir)
            .unwrap();
        let bob_attempt = app
            .inner
            .audit_export_lifecycle
            .reserve(&bob.account_id_hex, "receiver", &bob_dir)
            .unwrap();
        let file = |directory: &Path, id: &str| {
            let path = directory.join(format!("audit-{id}-v5-seg000001.jsonl"));
            fs::write(&path, b"source").unwrap();
            path
        };
        let on_wire = file(&alice_dir, &"a".repeat(32));
        let bob_wire = file(&bob_dir, &"b".repeat(32));
        app.inner.audit_export_lifecycle.prepared_source(
            &alice_attempt,
            marmot_forensics::local_delivery::source_identity(&on_wire).unwrap(),
        );
        app.inner.audit_export_lifecycle.prepared_source(
            &bob_attempt,
            marmot_forensics::local_delivery::source_identity(&bob_wire).unwrap(),
        );
        let other_alice = file(&alice_dir, &"c".repeat(32));
        age(&other_alice, UNIX_EPOCH);
        assert!(app.expire_audit_file(&other_alice).unwrap());
        let tomb = root.path().join(".wipe-tombstones/old");
        fs::create_dir_all(&tomb).unwrap();
        let remnant = file(&tomb, &"d".repeat(32));
        age(&remnant, UNIX_EPOCH);
        assert!(app.expire_audit_file(&remnant).unwrap());
        assert!(
            app.inner
                .audit_export_lifecycle
                .admit(&alice_attempt, || ())
                .is_some()
        );
        assert!(
            app.inner
                .audit_export_lifecycle
                .admit(&bob_attempt, || ())
                .is_some()
        );
        age(&on_wire, UNIX_EPOCH);
        assert!(app.expire_audit_file(&on_wire).unwrap());
        assert!(
            app.inner
                .audit_export_lifecycle
                .admit(&alice_attempt, || ())
                .is_none()
        );
        assert!(
            app.inner
                .audit_export_lifecycle
                .admit(&bob_attempt, || ())
                .is_some()
        );
    }
}

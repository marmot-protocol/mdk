//! Durable attachment acquisition. The account worker admits transfers;
//! HTTP and crypto run on the cancellable media executor.
//! Bodies are retained in the account's encrypted media store (mdk#2314),
//! whose blocking file I/O, hashing and AEAD always run on the blocking pool.
use super::*;
use crate::AccountMediaStore;
use crate::media::AttachmentDownloadFailure;
use crate::runtime::attachment_controls::AttachmentUpdates;
use media_store::{Category, MediaError};
use storage_sqlite::SqliteAppStorage;
use storage_sqlite::{
    ATTACHMENT_ACQUISITION_BATCH_LIMIT, AttachmentAcquisition, SqliteAccountStorage,
};

const DEMAND_BATCH: usize = 32;
// Background HTTP has a two-minute whole-transfer deadline. Leave publication margin.
const LEASE_SECONDS: u64 = 3 * 60;
const EXPLICIT_LEASE_SECONDS: u64 = 20 * 60;
/// Compaction attempts that may roll back under one worker ownership.
const MAX_COMPACTION_ROLLBACKS: u32 = 3;
/// How long a rolled-back compaction waits before the next attempt, after
/// the first and the second rollback; the third ends the attempts for this
/// ownership. A cause that persists, such as another connection holding the
/// database or a full volume, no longer spends every attempt 15 s apart
/// (mdk#2923).
const COMPACTION_RETRY_SPACING: [Duration; 2] =
    [Duration::from_secs(60), Duration::from_secs(10 * 60)];
/// Rows, then file names, per media sweep batch.
const MEDIA_SWEEP_BATCH: usize = 256;
/// How often the "Keep media" sweep runs after worker start. Its windows are
/// measured in days, so a sweep every tick would only rescan.
const KEEP_MEDIA_SWEEP_INTERVAL: Duration = Duration::from_secs(60 * 60);
/// How long one "Keep media" pass removes before leaving the rest to the
/// next tick.
const KEEP_MEDIA_SWEEP_BUDGET: Duration = Duration::from_millis(250);
/// How often deferred housekeeping is checked again once nothing else is
/// owed: free-page reclaim, an owed WAL truncate, and a compaction that was
/// not yet worthwhile or did not fit (mdk#2923 §4). Deletions recheck sooner.
const HOUSEKEEPING_RECHECK_INTERVAL: Duration = Duration::from_secs(60 * 60);

type PermitWait = std::pin::Pin<
    Box<
        dyn std::future::Future<Output = Result<OwnedSemaphorePermit, tokio::sync::AcquireError>>
            + Send,
    >,
>;

/// At most one queued permit request per active account. Keeping the future
/// across worker select turns preserves Tokio semaphore FIFO fairness.
#[derive(Default)]
pub(super) struct Admission {
    /// Tracks every blocking housekeeping task spawned for this admission so
    /// worker teardown cancels and drains them before cache eviction (mdk#3801).
    tasks: super::WorkerTaskScope,
    housekeeping_started: bool,
    attempts_reclaimed: bool,
    waiting: Option<PermitWait>,
    permit: Option<OwnedSemaphorePermit>,
    /// The media sweep running on the blocking pool, if any.
    media_sweep: Option<tokio::task::JoinHandle<()>>,
    /// The outgoing upload promotion pass running on the blocking pool, if
    /// any, and where the next one resumes.
    upload_promotion:
        Option<tokio::task::JoinHandle<(Option<storage_sqlite::AttachmentUploadOwner>, bool)>>,
    upload_cursor: Option<storage_sqlite::AttachmentUploadOwner>,
    /// A pass skipped the batch in `upload_promotion`. That pass may have
    /// come for an owner the batch's read missed, so the batch's completion
    /// runs one more pass even when it was idle (mdk#3378).
    upload_skipped: bool,
    /// The legacy body migration batch running on the blocking pool, if any.
    legacy_migration: Option<tokio::task::JoinHandle<()>>,
    /// The one-time database compaction ran under this worker; it is not
    /// attempted again until the next worker ownership.
    compaction_attempted: bool,
    /// The maintenance task found the one-time compaction due. Only then
    /// does the worker wait on the blocking pool for it; a tick with nothing
    /// due costs the worker nothing.
    compaction_due: Arc<std::sync::atomic::AtomicBool>,
    /// Compactions that rolled back under this worker. After
    /// [`MAX_COMPACTION_ROLLBACKS`] it is not attempted again until the next
    /// worker ownership, so a failure that repeats cannot rebuild the
    /// in-memory copy every tick.
    compaction_rollbacks: u32,
    /// A rolled-back compaction is not attempted again before this.
    compaction_retry_at: Option<TokioInstant>,
    /// This worker settled the WAL truncate an earlier process may have left
    /// owed (recorded nowhere): set only once a maintenance pass tried it,
    /// so a pass that failed before that leaves it for the next one.
    startup_wal_settled: Arc<std::sync::atomic::AtomicBool>,
    /// When the "Keep media" sweep (mdk#2314 step 10) next runs: `None` at
    /// worker start, then hourly.
    keep_media_due: Option<TokioInstant>,
    /// A sweep stopped at its time budget with attachments still past the
    /// window, or failed: the next tick runs it again.
    keep_media_more: Arc<std::sync::atomic::AtomicBool>,
    /// What idle housekeeping has derived from the opened database's data
    /// (mdk#2923 §4): finished one-time work stops, and the media sweep runs
    /// only when something may have left work for it.
    pub(super) latches: HousekeepingLatches,
    /// Optional deterministic test barrier that holds a queued housekeeping
    /// blocking task right before it begins executing its phases.
    #[cfg(test)]
    housekeeping_start_gate: Option<Arc<HousekeepingBlockingGate>>,
    /// Optional deterministic test barrier that holds housekeeping right after
    /// reading the download policy and immediately before legacy migration.
    #[cfg(test)]
    housekeeping_post_policy_gate: Option<Arc<HousekeepingBlockingGate>>,
    /// Optional deterministic test barrier that holds `run_transfer_pass` after
    /// permission evaluation/lease acquisition and preparation, right before
    /// entering `claim()`.
    #[cfg(test)]
    before_claim_gate: Option<Arc<HousekeepingBlockingGate>>,
    /// Optional deterministic test barrier that holds `run_transfer_pass`
    /// inside `run_claim` (after `while_allowed` checks approval and right
    /// before executing the SQLite claim transaction).
    #[cfg(test)]
    before_sqlite_claim_gate: Option<Arc<HousekeepingBlockingGate>>,
    /// Optional deterministic test barrier that holds the spawned blocking
    /// task right before calling `attach_existing_body`.
    #[cfg(test)]
    before_attach_gate: Option<Arc<HousekeepingBlockingGate>>,
    /// Optional deterministic test barrier that holds `attach_existing_body`
    /// immediately after `media.attach_existing` returns
    /// `PublishOutcome::Superseded` and before the follow-up SQLite ownership
    /// check.
    #[cfg(test)]
    after_attach_superseded_gate: Option<Arc<HousekeepingBlockingGate>>,
}

#[cfg(test)]
pub(super) struct HousekeepingBlockingGate {
    arrived: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    released: std::sync::Mutex<bool>,
    cv: std::sync::Condvar,
}

#[cfg(test)]
pub(super) struct HousekeepingGateGuard {
    gate: Arc<HousekeepingBlockingGate>,
    arrived: tokio::sync::oneshot::Receiver<()>,
}

#[cfg(test)]
impl HousekeepingGateGuard {
    pub(super) async fn wait_until_arrived_or_exit(
        &mut self,
        task: &mut tokio::task::JoinHandle<()>,
    ) {
        tokio::select! {
            res = &mut self.arrived => {
                res.expect("housekeeping blocking gate sender dropped before arrival");
            }
            res = task => {
                panic!("housekeeping batch exited before reaching blocking checkpoint: {res:?}");
            }
        }
    }

    pub(super) fn release(&self) {
        self.gate.release();
    }
}

#[cfg(test)]
impl Drop for HousekeepingGateGuard {
    fn drop(&mut self) {
        self.gate.release();
    }
}

#[cfg(test)]
impl HousekeepingBlockingGate {
    pub(super) fn new() -> (Arc<Self>, HousekeepingGateGuard) {
        let (arrived_tx, arrived_rx) = tokio::sync::oneshot::channel();
        let gate = Arc::new(Self {
            arrived: std::sync::Mutex::new(Some(arrived_tx)),
            released: std::sync::Mutex::new(false),
            cv: std::sync::Condvar::new(),
        });
        let guard = HousekeepingGateGuard {
            gate: Arc::clone(&gate),
            arrived: arrived_rx,
        };
        (gate, guard)
    }

    fn arrive_and_wait(&self) {
        if let Some(tx) = self
            .arrived
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            let _ = tx.send(());
        }
        let mut released = self
            .released
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while !*released {
            released = self
                .cv
                .wait(released)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }

    fn release(&self) {
        let mut released = self
            .released
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *released = true;
        self.cv.notify_all();
    }
}

/// Housekeeping state derived from one opened account database. Keyed to its
/// [`SqliteAppStorage::connection_serial`]: a reopened, reset or replaced
/// database starts unlatched and derives everything again from its data.
/// Only terminal outcomes latch; deferred ones are rechecked on a deadline.
#[derive(Default)]
pub(super) struct HousekeepingLatches {
    serial: Option<u64>,
    /// No legacy attachment body and no legacy upload that could add one.
    legacy_bodies_done: Arc<std::sync::atomic::AtomicBool>,
    /// No avatar image held in the database; nothing writes one any more.
    database_avatars_done: Arc<std::sync::atomic::AtomicBool>,
    /// The database is already incremental, so the one-time compaction can
    /// never be due on it.
    compaction_settled: Arc<std::sync::atomic::AtomicBool>,
    /// When deferred housekeeping (reclaim, an owed WAL truncate, a
    /// compaction not yet worthwhile, too large or too tight) is checked
    /// again. `None` means now.
    recheck_due: Option<TokioInstant>,
    /// The deletion count the last housekeeping batch saw: a deletion frees
    /// pages, so reclaim checks again.
    batch_cleanup_seen: Option<i64>,
    /// The per-account post-commit media-cleanup counter last observed by the
    /// housekeeping batch, covering deletions across any connection to this
    /// account's database (mdk#2923, mdk#3265).
    batch_storage_work_seen: u64,
    /// The deletion count, and the other-connection commit count, the last
    /// media sweep started from. `None` means a sweep is owed.
    sweep_cleanup_seen: Option<i64>,
    sweep_foreign_seen: Option<i64>,
    /// The per-account post-commit media-cleanup counter last observed by the
    /// media sweep.
    sweep_storage_work_seen: u64,
    /// The last sweep batch did not reach the end of the store, or failed.
    sweep_unfinished: Arc<std::sync::atomic::AtomicBool>,
    /// A deletion or foreign commit arrived while a bounded sweep pass was
    /// already in progress. Let the current pass finish for guaranteed forward
    /// progress, then run one fresh full pass from the start (since
    /// `MediaStore::sweep` resets its cursor at `report.complete`) so files in
    /// already-visited shards are reached without resetting `sweep_rescan`.
    sweep_again: Arc<std::sync::atomic::AtomicBool>,
    /// A batch failed. Its cursor may have moved past what it failed on, so
    /// a full pass from the start is owed. Finishing the current pass does
    /// not clear it; only starting that rescan does.
    sweep_rescan: Arc<std::sync::atomic::AtomicBool>,
    /// When the owed rescan runs: one housekeeping recheck after the
    /// failure, so a failure that persists costs one pass per recheck, not
    /// one per tick.
    sweep_rescan_due: Option<TokioInstant>,
    /// A queued housekeeping batch aborted optional work because maintenance
    /// paused before or during execution; re-check immediately once resumed.
    paused_interrupted: Arc<std::sync::atomic::AtomicBool>,
}

impl HousekeepingLatches {
    /// Resets everything when `storage` is not the database these were
    /// derived from.
    pub(super) fn bind(&mut self, storage: &SqliteAppStorage) {
        let serial = storage.connection_serial();
        if self.serial != Some(serial) {
            *self = Self {
                serial: Some(serial),
                ..Self::default()
            };
        }
    }

    fn done(flag: &std::sync::atomic::AtomicBool) -> bool {
        flag.load(std::sync::atomic::Ordering::Acquire)
    }

    pub(in crate::runtime::account_worker) fn needs_sweep_for_storage_work(
        &self,
        media_cleanup: u64,
    ) -> bool {
        self.sweep_cleanup_seen.is_none() || self.sweep_storage_work_seen != media_cleanup
    }

    pub(in crate::runtime::account_worker) fn needs_housekeeping_for_storage_work(
        &self,
        media_cleanup: u64,
    ) -> bool {
        self.batch_cleanup_seen.is_none() || self.batch_storage_work_seen != media_cleanup
    }
}

/// Starts a media sweep on the blocking pool unless one is still running:
/// to completion when the worker takes ownership, otherwise one batch, and
/// then only while something may have left work for it (mdk#2923 §4):
/// - this connection deleted a `media_files` or `attachment_partial` row
///   (`media_cleanup_epoch`), or any connection to this account's database
///   committed such a deletion (`storage_work_cleanup`), which can leave a
///   file with no row;
/// - another connection or process committed (`PRAGMA data_version`);
/// - the media store reports a best-effort unlink, truncate or abandon that
///   failed;
/// - the last batch did not reach the end of the store, or failed.
///
/// If a new deletion or foreign commit arrives while an earlier bounded pass
/// is still unfinished, the current pass finishes first (so busy accounts
/// always make forward progress) and one follow-up pass runs from the start
/// once it completes so files in already-visited shards are not stranded
/// behind the cursor. After a failed batch (which clears `sweep_unfinished`
/// and schedules a full rescan on the hourly recheck), the owed hourly rescan
/// covers files in already-visited shards without breaking the hourly limit.
///
/// A crash leaves its orphans to the sweep that runs when the next worker
/// takes ownership.
fn spawn_media_sweep(
    admission: &mut Admission,
    storage: &SqliteAppStorage,
    media: AccountMediaStore,
    storage_work_cleanup: u64,
    until_complete: bool,
    telemetry: &marmot_observability::PerformanceRecorder,
) {
    use std::sync::atomic::Ordering;
    if admission
        .media_sweep
        .as_ref()
        .is_some_and(|task| !task.is_finished())
    {
        return;
    }
    let latches = &mut admission.latches;
    latches.bind(storage);
    // A failed batch owes a rescan from the start on the next recheck.
    let mut rescan_now = false;
    if latches.sweep_rescan.load(Ordering::Acquire) {
        let now = TokioInstant::now();
        match latches.sweep_rescan_due {
            None => latches.sweep_rescan_due = Some(now + HOUSEKEEPING_RECHECK_INTERVAL),
            Some(due) if now >= due => rescan_now = true,
            Some(_) => {}
        }
    }
    // Read before the batch starts, so a deletion while it runs is seen.
    // A failed read counts as a change.
    let cleanup = storage.media_cleanup_epoch().ok();
    let foreign = storage.foreign_commit_version().ok();
    // A failed unlink, truncate or abandon may have left its file behind the
    // cursor of a pass in progress, so it owes a pass from the start.
    let store_owed = media.take_sweep_owed();
    let unfinished = latches.sweep_unfinished.load(Ordering::Acquire);
    let deletion_or_foreign_changed = (cleanup.is_none() || cleanup != latches.sweep_cleanup_seen)
        || (foreign.is_none() || foreign != latches.sweep_foreign_seen)
        || (latches.sweep_storage_work_seen != storage_work_cleanup);
    let owed = until_complete
        | rescan_now
        | store_owed
        | unfinished
        | latches.sweep_cleanup_seen.is_none()
        | deletion_or_foreign_changed;
    if !owed {
        return;
    }
    latches.sweep_cleanup_seen = cleanup;
    latches.sweep_foreign_seen = foreign;
    latches.sweep_storage_work_seen = storage_work_cleanup;
    // Each of these three requires an immediate restart from the start of the
    // store. The cursor restart takes the store's sweep lock, which an earlier
    // batch may still hold, so it runs on the blocking pool with the sweep.
    // A deletion or foreign commit arriving mid-pass instead queues one
    // follow-up pass once the current pass finishes, preserving forward
    // progress on busy accounts and keeping `sweep_rescan`'s hourly limit.
    let restart = rescan_now || until_complete || store_owed;
    if restart {
        latches.sweep_rescan.store(false, Ordering::Release);
        latches.sweep_rescan_due = None;
        latches.sweep_again.store(false, Ordering::Release);
    } else if unfinished && deletion_or_foreign_changed {
        latches.sweep_again.store(true, Ordering::Release);
    }
    let unfinished = latches.sweep_unfinished.clone();
    let sweep_again = latches.sweep_again.clone();
    let rescan = latches.sweep_rescan.clone();
    let cancel = admission.tasks.token();
    // Timed on the blocking pool (mdk#2923); a batch that never runs or
    // panics drops its span, which records it as cancelled.
    let batch = telemetry.observe(RuntimeOp::WorkerMediaSweep);
    admission.media_sweep = Some(admission.tasks.spawn_blocking(move || {
        if cancel.is_cancelled() {
            batch.finish(TelemetryOutcome::Cancelled);
            return;
        }
        if restart {
            media.restart_sweep();
        }
        let outcome = loop {
            if cancel.is_cancelled() {
                break TelemetryOutcome::Cancelled;
            }
            match media.sweep(MEDIA_SWEEP_BATCH) {
                Ok(report) if until_complete && !report.complete => {}
                Ok(report) => {
                    let still_unfinished = if report.complete {
                        sweep_again.swap(false, Ordering::AcqRel)
                    } else {
                        true
                    };
                    unfinished.store(still_unfinished, Ordering::Release);
                    break TelemetryOutcome::Success;
                }
                Err(_) => {
                    // Not again next tick: a failure that persists would
                    // repeat every 15 s. A full rescan is owed instead, on
                    // the next recheck.
                    unfinished.store(false, Ordering::Release);
                    sweep_again.store(false, Ordering::Release);
                    rescan.store(true, Ordering::Release);
                    tracing::warn!(target: "marmot_app::runtime", method = "media_sweep",
                        "media store sweep deferred");
                    break TelemetryOutcome::Failure;
                }
            }
        };
        batch.finish(outcome);
    }));
}
/// Starts one page of outgoing upload promotion on the blocking pool unless
/// one is still running. Each run resumes after the last, so uploads that
/// cannot promote yet never starve the rest; a promotion wakes attachment
/// observers with a state change. A batch requests another worker pass on
/// completion when it promoted, left a page, or a pass skipped it.
fn spawn_upload_promotion(
    admission: &mut Admission,
    storage: SqliteAccountStorage,
    media: AccountMediaStore,
    updates: AttachmentUpdates,
    telemetry: &marmot_observability::PerformanceRecorder,
) {
    // Consume even a finished batch through ready(), preserving its wakeup,
    // and owe the skipped pass a follow-up.
    if admission.upload_promotion.is_some() {
        admission.upload_skipped = true;
        return;
    }
    // Only a file-backed upload promotes. With none, and no page in
    // progress, there is nothing to page (mdk#2923). A failed read still
    // runs the pass.
    if admission.upload_cursor.is_none()
        && matches!(storage.app_storage().has_file_backed_uploads(), Ok(false))
    {
        return;
    }
    let after = admission.upload_cursor.take();
    let cancel = admission.tasks.token();
    let batch = telemetry.observe(RuntimeOp::WorkerUploadPromotion);
    admission.upload_promotion = Some(admission.tasks.spawn_blocking(move || {
        if cancel.is_cancelled() {
            batch.finish(TelemetryOutcome::Cancelled);
            return (after, false);
        }
        match crate::media::outgoing::promote_uploads(
            &storage.app_storage(),
            &media,
            after.as_ref(),
            crate::media::outgoing::UPLOAD_PROMOTION_BATCH,
        ) {
            Ok((next, promoted)) => {
                let more = next.is_some() || promoted;
                if promoted {
                    updates.state_changed();
                }
                batch.finish(TelemetryOutcome::Success);
                (next, more)
            }
            Err(_) => {
                tracing::warn!(target: "marmot_app::runtime", method = "outgoing_upload_promotion",
                    "outgoing upload promotion deferred");
                batch.finish(TelemetryOutcome::Failure);
                (None, false)
            }
        }
    }));
}

/// Starts one housekeeping batch on the blocking pool, unless one is still
/// running or none of its parts is owed (mdk#2923 §4):
/// - the "Keep media" setting (mdk#2314 step 10), at worker start, then
///   hourly, or again while a pass left more;
/// - moving legacy database bodies, then database-held avatar images, into
///   the media store (mdk#2314 steps 6 and 9), until the data shows none is
///   left;
/// - returning freed database pages to the filesystem once the database is
///   incremental, and a WAL truncate the startup or an earlier pass owes;
/// - checking whether the one-time compaction is due, until the database is
///   incremental.
///
/// Finished work latches for the life of the opened database; a deferred
/// outcome never does. Keep-media more runs again on the next tick. An owed
/// WAL truncate is retried hourly or after a deletion. The compaction check
/// (not worthwhile, too large or too tight) runs on every batch while a
/// migration is owed, otherwise hourly or after a deletion. The startup
/// truncate runs on the first batch. A batch that pauses for free space,
/// resumes, finishes, or drops a corrupt body wakes attachment observers.
/// When `maintenance_paused` is true, only the user-selected "Keep media"
/// retention sweep runs on its startup/hourly schedule; legacy body migration,
/// database-held avatar migration, page reclamation, and compaction checks wait
/// until maintenance resumes.
pub(super) fn spawn_legacy_migration(
    client: &AppClient,
    shared: &RuntimeSharedServices,
    admission: &mut Admission,
    maintenance_paused: bool,
) {
    use std::sync::atomic::Ordering;
    if client.app.inner.config.cursor_persistence == crate::CursorPersistence::Frozen
        || admission
            .legacy_migration
            .as_ref()
            .is_some_and(|task| !task.is_finished())
    {
        return;
    }
    let Ok(storage) = client.app.account_storage(&client.state.label) else {
        return;
    };
    let app_storage = storage.app_storage();
    admission.latches.bind(&app_storage);
    let now = TokioInstant::now();
    let sweep_keep_media = admission.keep_media_more.load(Ordering::Acquire)
        || admission.keep_media_due.is_none_or(|due| now >= due);
    let latches = &mut admission.latches;
    let was_paused_interrupted =
        !maintenance_paused && latches.paused_interrupted.swap(false, Ordering::AcqRel);
    let legacy_owed =
        !maintenance_paused && !HousekeepingLatches::done(&latches.legacy_bodies_done);
    let avatars_owed =
        !maintenance_paused && !HousekeepingLatches::done(&latches.database_avatars_done);
    let startup = !maintenance_paused && !admission.startup_wal_settled.load(Ordering::Acquire);
    let recheck = !maintenance_paused
        && (was_paused_interrupted || latches.recheck_due.is_none_or(|due| now >= due));
    // A deletion frees pages: reclaim checks again. A failed read counts as
    // one, so the batch still runs. Sample the per-account counter before
    // reading `media_cleanup_epoch` so a concurrent commit landing in between
    // stays unseen. While paused, leave both untouched so deletions during
    // pause are still noticed on resume.
    let storage_work_cleanup =
        (!maintenance_paused).then(|| client.app.storage_work_media_cleanup(&client.state.label));
    let cleanup = (!maintenance_paused)
        .then(|| app_storage.media_cleanup_epoch().ok())
        .flatten();
    let deleted = !maintenance_paused
        && (cleanup.is_none()
            || cleanup != latches.batch_cleanup_seen
            || storage_work_cleanup.is_some_and(|seen| seen != latches.batch_storage_work_seen));
    // An owed WAL truncate is not a trigger of its own: every batch retries
    // it, so it waits for the hourly recheck or a deletion. A reader that
    // keeps blocking it then costs one batch per recheck, not one per tick.
    if !(sweep_keep_media || legacy_owed || avatars_owed || startup || recheck || deleted) {
        return;
    }
    if sweep_keep_media {
        admission.keep_media_more.store(false, Ordering::Release);
        admission.keep_media_due = Some(now + KEEP_MEDIA_SWEEP_INTERVAL);
    }
    if !maintenance_paused {
        latches.batch_cleanup_seen = cleanup;
        if let Some(seen) = storage_work_cleanup {
            latches.batch_storage_work_seen = seen;
        }
    }
    if recheck {
        latches.recheck_due = Some(now + HOUSEKEEPING_RECHECK_INTERVAL);
    }
    // While a migration is owed, every batch checks: the batch that frees
    // the pages also sees them, after its legacy and avatar steps. A
    // deletion frees pages too. Neither happens on an idle tick, so this
    // costs an idle account nothing.
    let check_compaction = !maintenance_paused
        && (recheck || deleted || legacy_owed || avatars_owed)
        && !admission.compaction_attempted
        && !HousekeepingLatches::done(&latches.compaction_settled);
    let optional_work =
        legacy_owed || avatars_owed || startup || recheck || deleted || check_compaction;
    let legacy_done = latches.legacy_bodies_done.clone();
    let avatars_done = latches.database_avatars_done.clone();
    let compaction_settled = latches.compaction_settled.clone();
    let paused_interrupted = latches.paused_interrupted.clone();
    let paused_watch = client.runtime.subscribe_maintenance_paused();
    let label = client.state.label.clone();
    let media = match client.app.account_media_store(&label, &storage) {
        Ok(media) => media,
        Err(_) => {
            if sweep_keep_media {
                admission.keep_media_more.store(true, Ordering::Release);
            }
            if was_paused_interrupted {
                paused_interrupted.store(true, Ordering::Release);
            }
            tracing::warn!(target: "marmot_app::storage_maintenance",
                method = "migrate_legacy_attachments",
                "legacy attachment migration batch deferred");
            return;
        }
    };
    let fallback_policy =
        super::super::attachment_controls::default_policy(&client.app.inner.config);
    let account_dir = client.app.account_dir(&label);
    let progress = client.app.legacy_media_migration(&label);
    let presentation_signals = client.app.inner.presentation_signals.clone();
    let updates = shared.attachment_updates.clone();
    let startup_wal_settled = admission.startup_wal_settled.clone();
    let compaction_due = admission.compaction_due.clone();
    let keep_media_more = admission.keep_media_more.clone();
    let cancel = admission.tasks.token();
    #[cfg(test)]
    let start_gate = admission.housekeeping_start_gate.clone();
    #[cfg(test)]
    let post_policy_gate = admission.housekeeping_post_policy_gate.clone();
    let batch = shared
        .observer
        .performance()
        .observe(RuntimeOp::WorkerMaintenanceHousekeepingBatch);
    admission.legacy_migration = Some(admission.tasks.spawn_blocking(move || {
        #[cfg(test)]
        if let Some(gate) = start_gate {
            gate.arrive_and_wait();
        }
        if cancel.is_cancelled() {
            if sweep_keep_media {
                keep_media_more.store(true, Ordering::Release);
            }
            batch.finish(TelemetryOutcome::Cancelled);
            return;
        }
        let app_storage = storage.app_storage();
        // "Keep media" first, so bodies past the window are not moved only
        // to be removed. Keep-media expiry runs even while maintenance is
        // paused so user-selected retention windows are still enforced on
        // their startup/hourly schedule.
        let mut outcome = TelemetryOutcome::Success;
        if sweep_keep_media {
            let deadline = std::time::Instant::now() + KEEP_MEDIA_SWEEP_BUDGET;
            match super::super::attachment_storage::clean_past_keep_window(
                &app_storage,
                &media,
                Some(deadline),
            ) {
                Ok((removed, more)) => {
                    if more {
                        keep_media_more.store(true, Ordering::Release);
                    }
                    if removed > 0 {
                        tracing::info!(target: "marmot_app::storage_maintenance",
                            method = "keep_media_sweep", removed, more,
                            "attachments past the keep media window removed");
                        // Rows leave Ready for CleanedBySetting.
                        updates.state_changed();
                    }
                }
                Err(_) => {
                    // Deferred by an error: the batch still runs the rest,
                    // but its span reports the failure.
                    outcome = TelemetryOutcome::Failure;
                    keep_media_more.store(true, Ordering::Release);
                    tracing::warn!(target: "marmot_app::storage_maintenance",
                        method = "keep_media_sweep",
                        "keep media sweep deferred");
                }
            }
        }
        // Re-read the session's live pause watch before starting optional
        // housekeeping and between every phase so a pause acknowledged while
        // this batch was queued, sweeping retention, or waiting on SQLite for
        // the download policy immediately stops migrations, page reclamation,
        // and compaction checks.
        let paused_now =
            || maintenance_paused || *paused_watch.borrow() || paused_watch.has_changed().is_err();
        if paused_now() {
            if !maintenance_paused && optional_work {
                paused_interrupted.store(true, Ordering::Release);
            }
            batch.finish(outcome);
            return;
        }
        if cancel.is_cancelled() {
            batch.finish(TelemetryOutcome::Cancelled);
            return;
        }
        let Ok(reserve) = app_storage
            .attachment_download_policy(&fallback_policy)
            .map(|policy| policy.disk_reserve)
        else {
            tracing::warn!(target: "marmot_app::storage_maintenance",
                method = "migrate_legacy_attachments",
                "legacy attachment migration batch deferred");
            batch.finish(TelemetryOutcome::Failure);
            return;
        };
        #[cfg(test)]
        if let Some(gate) = post_policy_gate {
            gate.arrive_and_wait();
        }
        if cancel.is_cancelled() {
            batch.finish(TelemetryOutcome::Cancelled);
            return;
        }
        if paused_now() {
            paused_interrupted.store(true, Ordering::Release);
            batch.finish(outcome);
            return;
        }
        let free = || crate::media::attachment_resume::available_space(&account_dir);
        if legacy_owed {
            let changed = crate::media::legacy_migration::run_batch(
                &app_storage,
                &media,
                reserve,
                &free,
                &progress,
            );
            if changed {
                // A moved, paused or dropped body: a dropped one leaves Ready.
                updates.state_changed();
            }
            // Finished only when the data shows nothing left, including a
            // legacy upload whose promotion would add a body; a pause or a
            // deferral leaves it owed.
            if matches!(app_storage.has_legacy_attachment_work(), Ok(false)) {
                legacy_done.store(true, Ordering::Release);
            }
        }
        if cancel.is_cancelled() {
            batch.finish(TelemetryOutcome::Cancelled);
            return;
        }
        if paused_now() {
            paused_interrupted.store(true, Ordering::Release);
            batch.finish(outcome);
            return;
        }
        // Then images still held in the database move into cache files
        // (mdk#2314 step 9), so compaction can return their pages.
        if avatars_owed {
            if crate::media::avatar_files::run_batch(&app_storage, &media, reserve, &free) {
                presentation_signals.wake_account(&label);
                let _ = presentation_signals.avatars.send(label.clone());
            }
            if matches!(app_storage.has_database_held_avatars(), Ok(false)) {
                avatars_done.store(true, Ordering::Release);
            }
        }
        if cancel.is_cancelled() {
            batch.finish(TelemetryOutcome::Cancelled);
            return;
        }
        if paused_now() {
            paused_interrupted.store(true, Ordering::Release);
            batch.finish(outcome);
            return;
        }
        if crate::media::storage_compaction::reclaim(&app_storage, startup) && startup {
            startup_wal_settled.store(true, Ordering::Release);
        }
        if cancel.is_cancelled() {
            batch.finish(TelemetryOutcome::Cancelled);
            return;
        }
        if paused_now() {
            paused_interrupted.store(true, Ordering::Release);
            batch.finish(outcome);
            return;
        }
        if check_compaction {
            // An incremental database never needs the one-time compaction:
            // that is terminal. Anything else is checked again later.
            if matches!(app_storage.database_space(), Ok(space) if space.incremental) {
                compaction_settled.store(true, Ordering::Release);
            } else if crate::media::storage_compaction::compaction_check(
                &app_storage,
                reserve,
                &free,
                &progress,
            )
            .is_some()
            {
                compaction_due.store(true, Ordering::Release);
            }
        }
        batch.finish(outcome);
    }));
}

/// The one-time database compaction (mdk#2314 step 6), once the maintenance
/// task found it due and this worker has not attempted it, awaited on the
/// blocking pool. The worker makes no storage calls while it waits, so the
/// `VACUUM` holding the account connection never parks an async thread.
/// Skipped while a migration batch still runs; the next tick checks again.
/// When nothing is due the worker does not wait at all.
pub(super) async fn compact_if_due(
    client: &AppClient,
    shared: &RuntimeSharedServices,
    admission: &mut Admission,
) {
    if client.app.inner.config.cursor_persistence == crate::CursorPersistence::Frozen
        || admission.compaction_attempted
        || admission
            .compaction_retry_at
            .is_some_and(|at| TokioInstant::now() < at)
        || !admission
            .compaction_due
            .load(std::sync::atomic::Ordering::Acquire)
        || admission
            .legacy_migration
            .as_ref()
            .is_some_and(|task| !task.is_finished())
    {
        return;
    }
    admission
        .compaction_due
        .store(false, std::sync::atomic::Ordering::Release);
    let Ok(storage) = client.app.account_storage(&client.state.label) else {
        return;
    };
    let fallback_policy =
        super::super::attachment_controls::default_policy(&client.app.inner.config);
    let account_dir = client.app.account_dir(&client.state.label);
    let progress = client.app.legacy_media_migration(&client.state.label);
    let updates = shared.attachment_updates.clone();
    let cancel = admission.tasks.token();
    let attempted = admission
        .tasks
        .spawn_blocking(move || {
            if cancel.is_cancelled() {
                return None;
            }
            let app_storage = storage.app_storage();
            let reserve = app_storage
                .attachment_download_policy(&fallback_policy)
                .ok()?
                .disk_reserve;
            Some(crate::media::storage_compaction::compact_if_due(
                &app_storage,
                reserve,
                &|| crate::media::attachment_resume::available_space(&account_dir),
                &progress,
                // Rare, twice per compaction: reported as a state change, which
                // costs observers one read each.
                &|| updates.state_changed(),
            ))
        })
        .await;
    if let Ok(Some(attempt)) = attempted {
        admission.record_compaction(attempt);
    }
}

impl Admission {
    pub(super) fn with_tasks(tasks: super::WorkerTaskScope) -> Self {
        Self {
            tasks,
            ..Self::default()
        }
    }
    /// Counts a compaction attempt: one that ran is not repeated under this
    /// worker, and rollbacks stop being retried after
    /// [`MAX_COMPACTION_ROLLBACKS`].
    pub(super) fn record_compaction(
        &mut self,
        attempt: crate::media::storage_compaction::CompactionAttempt,
    ) {
        use crate::media::storage_compaction::CompactionAttempt;
        match attempt {
            CompactionAttempt::Done => self.compaction_attempted = true,
            CompactionAttempt::RolledBack => {
                self.compaction_rollbacks += 1;
                self.compaction_attempted = self.compaction_rollbacks >= MAX_COMPACTION_ROLLBACKS;
                // Check again once the spacing has passed, not on the next
                // tick and not only at the hourly recheck.
                if let Some(spacing) = COMPACTION_RETRY_SPACING
                    .get(self.compaction_rollbacks as usize - 1)
                    .filter(|_| !self.compaction_attempted)
                {
                    let at = TokioInstant::now() + *spacing;
                    self.compaction_retry_at = Some(at);
                    self.latches.recheck_due =
                        Some(self.latches.recheck_due.map_or(at, |due| due.min(at)));
                }
            }
            CompactionAttempt::NotDue => {}
        }
    }

    pub(super) fn release_transfer_wait(&mut self) {
        self.waiting = None;
        self.permit = None;
    }

    pub(super) fn is_waiting(&self) -> bool {
        self.waiting.is_some() || self.upload_promotion.is_some()
    }
    pub(super) async fn ready(&mut self) -> bool {
        tokio::select! {
            permit = async { self.waiting.as_mut().unwrap().await }, if self.waiting.is_some() => {
                self.permit = permit.ok();
                self.waiting = None;
                true
            }
            result = async { self.upload_promotion.as_mut().unwrap().await }, if self.upload_promotion.is_some() => {
                self.upload_promotion = None;
                let (next, more) = result.unwrap_or_default();
                self.upload_cursor = next;
                // Clear the skip even when `more` already wakes the worker.
                let skipped = std::mem::take(&mut self.upload_skipped);
                more || skipped
            }
            else => false,
        }
    }
}

fn reference(
    slot: &serde_json::Value,
    epoch: u64,
    loopback: bool,
) -> Option<crate::MediaAttachmentReference> {
    let tag = serde_json::from_value::<Vec<String>>(slot.clone()).ok()?;
    crate::parse_media_attachment(&tag, Some(epoch), loopback).ok()
}

#[cfg(test)]
fn admit_demands(storage: &SqliteAppStorage, now: u64, loopback: bool) -> Result<bool, AppError> {
    let demands = storage.attachment_worker_demands(DEMAND_BATCH)?;
    let more = demands.len() == DEMAND_BATCH;
    for demand in demands {
        if storage
            .attachment_source_has_upload(
                &demand.group_id_hex,
                &demand.entry.message_id_hex,
                demand.entry.attachment_index,
            )
            .unwrap_or(false)
        {
            storage.acknowledge_attachment_worker_demand(&demand)?;
            continue;
        }
        if let Some(epoch) = demand.entry.source_epoch
            && let Some(reference) = reference(&demand.entry.slot, epoch, loopback)
        {
            let digest = crate::media::media_hash_from_reference(&reference)?;
            storage.request_automatic_acquisition(
                &demand.group_id_hex,
                &demand.entry,
                digest,
                now,
            )?;
        }
        storage.acknowledge_attachment_worker_demand(&demand)?;
    }
    Ok(more)
}

#[cfg(test)]
#[expect(
    clippy::too_many_arguments,
    reason = "policy-gated admission takes client, runtime permissions, storage, and policy explicitly"
)]
fn admit_demands_with_policy(
    client: &AppClient,
    shared: &RuntimeSharedServices,
    storage: &SqliteAppStorage,
    store_identity: &[u8],
    durable_automatic: bool,
    fetch_policy: storage_sqlite::AutomaticFetchPolicy,
    now: u64,
    loopback: bool,
) -> Result<bool, AppError> {
    let audit = crate::media::audit::MediaAuditSink::live(
        client.audit.clone(),
        client.app.audit_consent_tracker(),
    );
    admit_demands_with_policy_with_audit(
        client,
        shared,
        &audit,
        storage,
        store_identity,
        durable_automatic,
        fetch_policy,
        now,
        loopback,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "policy-gated admission takes client, runtime permissions, audit sink, storage, and policy explicitly"
)]
fn admit_demands_with_policy_with_audit(
    client: &AppClient,
    shared: &RuntimeSharedServices,
    audit: &crate::media::audit::MediaAuditSink,
    storage: &SqliteAppStorage,
    store_identity: &[u8],
    durable_automatic: bool,
    fetch_policy: storage_sqlite::AutomaticFetchPolicy,
    now: u64,
    loopback: bool,
) -> Result<bool, AppError> {
    let own_account_id_hex = client
        .app
        .account_home()
        .account(&client.state.label)?
        .account_id_hex;
    let demands = storage.attachment_worker_demands(DEMAND_BATCH)?;
    let more = demands.len() == DEMAND_BATCH;
    for demand in demands {
        if storage.attachment_source_has_upload(
            &demand.group_id_hex,
            &demand.entry.message_id_hex,
            demand.entry.attachment_index,
        ).unwrap_or_else(|_| {
            tracing::warn!(target: "marmot_app::runtime", method = "outgoing_retention_lookup", "optional outgoing retention lookup deferred");
            false
        }) {
            storage.acknowledge_attachment_worker_demand(&demand)?;
            continue;
        }
        if let Some(epoch) = demand.entry.source_epoch
            && let Some(reference) = reference(&demand.entry.slot, epoch, loopback)
        {
            let blocked = shared
                .attachment_permissions
                .evaluate_automatic_attachment(
                    storage,
                    store_identity,
                    &own_account_id_hex,
                    &client.app.inner.config,
                    durable_automatic,
                    fetch_policy,
                    &reference.media_type,
                    &demand.entry.sender,
                )?;
            // One parser result supplies both the download reference and digest.
            // Claim reparses the exact source-fenced slot, never client metadata.
            let digest = crate::media::media_hash_from_reference(&reference)?;
            let demand_result = storage.request_automatic_acquisition(
                &demand.group_id_hex,
                &demand.entry,
                digest,
                now,
            )?;
            if blocked.is_some()
                && let storage_sqlite::AttachmentDemand::Requested(reference) = demand_result
            {
                // Persist a permission-paused row instead of discarding the
                // demand so restoring connectivity, trusting the sender, or
                // relaxing policy automatically readmits it without a tap.
                if storage.park_attachment_permission(&reference)? {
                    record_pre_claim_download_audit(
                        audit,
                        Some(demand.group_id_hex.clone()),
                        marmot_forensics::AttachmentDownloadStatus::Blocked,
                        marmot_forensics::AttachmentFailureCategory::PolicyBlocked,
                    );
                }
            }
        }
        storage.acknowledge_attachment_worker_demand(&demand)?;
    }
    Ok(more)
}

/// Admits a download of up to `max` body bytes under the app's
/// [`media_store::DiskPolicy`]: the reserve plus what
/// [`DiskPolicy::download_need`](media_store::DiskPolicy::download_need) says
/// the download still writes. A job with a checkpoint (`recorded` bytes) is
/// credited one more append ([`media_store::CHECKPOINT_APPEND_MAX`]): a crash
/// between an append and its record can leave that much on disk unrecorded,
/// and free space already excludes it. The attempt cuts any such tail off
/// before its own checks, which use the exact length; worker admission and
/// readmission both decide through this function.
fn capacity(
    policy: &storage_sqlite::AttachmentDownloadPolicy,
    max: u64,
    recorded: Option<u64>,
    free: u64,
) -> bool {
    let disk = media_store::DiskPolicy {
        reserve_bytes: policy.disk_reserve,
    };
    admissible_limit(max)
        && disk.admit(free, admission_need(max, recorded)) == media_store::Admission::Admitted
}

/// What a download of up to `max` body bytes may still write, beyond the
/// reserve, crediting a recorded checkpoint with one unrecorded append (see
/// [`capacity`]). A job admission refuses parks with this as its target.
fn admission_need(max: u64, recorded: Option<u64>) -> u64 {
    let on_disk = recorded.map_or(0, |recorded| {
        recorded.saturating_add(media_store::CHECKPOINT_APPEND_MAX as u64)
    });
    media_store::DiskPolicy::download_need(max, on_disk)
}

/// Whether free space covers every transfer the runtime may run at once
/// ([`crate::runtime::ATTACHMENT_TRANSFER_LIMIT`]) each writing the most the
/// largest account limit (`limit_bound`) allows, above the reserve.
fn concurrent_admission_fits(
    policy: &storage_sqlite::AttachmentDownloadPolicy,
    free: u64,
    limit_bound: u64,
) -> bool {
    let disk = media_store::DiskPolicy {
        reserve_bytes: policy.disk_reserve,
    };
    let need = (crate::runtime::ATTACHMENT_TRANSFER_LIMIT as u64)
        .saturating_mul(media_store::DiskPolicy::download_need(limit_bound, 0));
    disk.admit(free, need) == media_store::Admission::Admitted
}

fn admissible_limit(max: u64) -> bool {
    max > 0 && max <= crate::media::MAX_ENCRYPTED_MEDIA_BLOB_BYTES
}

/// [`capacity`] for every parked job at once, as the one checkpoint
/// threshold readmission filters by before it limits its page: the inverse
/// of the same need rule, with the same unrecorded-append credit. The two
/// must agree for every recorded length (see the unit test).
fn readmit_admission(
    policy: &storage_sqlite::AttachmentDownloadPolicy,
    free: u64,
) -> storage_sqlite::ReadmitAdmission {
    let max = policy.transfer_limit;
    let needed = free
        .checked_sub(policy.disk_reserve)
        .filter(|_| admissible_limit(max))
        .and_then(|available| media_store::DiskPolicy::checkpoint_needed(max, available));
    match needed {
        Some(needed) => storage_sqlite::ReadmitAdmission {
            checkpointed_at_least: needed.saturating_sub(media_store::CHECKPOINT_APPEND_MAX as u64),
            uncheckpointed: needed == 0,
        },
        None => storage_sqlite::ReadmitAdmission::NONE,
    }
}

/// Complete one real storage observation before deciding whether work is cancelled.
async fn cancellation_observed(
    tasks: &super::WorkerTaskScope,
    storage: &SqliteAccountStorage,
    job: &AttachmentAcquisition,
    permission: Option<&super::super::attachment_permission::PermissionLease>,
) -> bool {
    if tasks.is_cancelled() {
        return true;
    }
    let store = storage.app_storage();
    let current = job.clone();
    let cancel = tasks.token();
    let active = tasks
        .spawn_blocking(move || {
            if cancel.is_cancelled() {
                return Ok((false, false));
            }
            Ok::<_, cgka_traits::StorageError>((
                store.attachment_transfer_is_active(&current, crate::unix_now_seconds())?,
                store.attachment_request_is_explicit(&current.reference)?,
            ))
        })
        .await;
    // Failure to observe is not cancellation. The transfer deadline and
    // publication fence still bound work while a storage read is unavailable.
    matches!(active, Ok(Ok((false, _))))
        || (permission.is_some_and(|p| !p.allowed()) && !matches!(active, Ok(Ok((_, true)))))
}

async fn cancelled(
    tasks: super::WorkerTaskScope,
    storage: SqliteAccountStorage,
    job: AttachmentAcquisition,
    mut updates: watch::Receiver<()>,
    permission: Option<super::super::attachment_permission::PermissionLease>,
) {
    let cancel = tasks.token();
    loop {
        if cancellation_observed(&tasks, &storage, &job, permission.as_ref()).await {
            return;
        }
        tokio::select! {
            _ = cancel.cancelled() => return,
            _ = updates.changed()=>{},
            _ = tokio::time::sleep(Duration::from_secs(1))=>{},
        }
    }
}

fn retry_at(storage: &SqliteAppStorage, job: &AttachmentAcquisition, now: u64) -> u64 {
    let attempts = storage
        .attachment_acquisition_status(&job.reference)
        .ok()
        .flatten()
        .map_or(1, |s| s.attempts);
    now.saturating_add(
        15_u64
            .saturating_mul(1_u64 << attempts.saturating_sub(1).min(8))
            .min(3600),
    )
}

/// What the attachment pass next owes (mdk#2923 step B): the earliest timed
/// row and whether some work has to be polled for. A failed read counts as
/// work to poll for.
fn pass_work(client: &AppClient, admission: &Admission) -> PassWork {
    use std::sync::atomic::Ordering;
    let frozen = client.app.cursor_persistence() == crate::CursorPersistence::Frozen;
    let read = (|| {
        let storage = client.app.account_storage(&client.state.label)?;
        let app_storage = storage.app_storage();
        let automatic = app_storage
            .attachment_download_policy(&super::super::attachment_controls::default_policy(
                &client.app.inner.config,
            ))?
            .automatic;
        let mut work = app_storage.attachment_work_schedule(automatic)?;
        // The pass admits demands only for automatic, app-managed downloads on
        // non-frozen runtimes; otherwise they wait for the host and are not
        // owed here.
        work.pending_now &= !frozen
            && automatic
            && client.app.inner.config.attachment_acquisition_mode
                != crate::AttachmentAcquisitionMode::HostManaged;
        Ok::<_, AppError>(work)
    })();
    let Ok(work) = read else {
        return PassWork {
            now: scheduler_now(client),
            next_at: None,
            polling: true,
            rescan_at: None,
        };
    };
    let running = |task: &Option<tokio::task::JoinHandle<()>>| {
        task.as_ref().is_some_and(|task| !task.is_finished())
    };
    let latches = &admission.latches;
    let storage_work_cleanup = client.app.storage_work_media_cleanup(&client.state.label);
    // A media sweep batch wakes nothing when it ends, a deletion that arrived
    // while a sweep was running still owes a sweep after it finishes (skipped
    // on Frozen runtimes, where transfer passes never run `spawn_media_sweep`),
    // a cross-connection demand left behind after a pass retries in 15 s, and a
    // failed sweep batch owes a rescan the next pass schedules: poll for those.
    // An upload promotion's completion wakes the worker itself (#3374).
    let polling = work.polling
        || work.pending_now
        || running(&admission.media_sweep)
        || latches.sweep_unfinished.load(Ordering::Acquire)
        || (!frozen && latches.sweep_storage_work_seen != storage_work_cleanup)
        || (latches.sweep_rescan.load(Ordering::Acquire) && latches.sweep_rescan_due.is_none());
    PassWork {
        now: scheduler_now(client),
        next_at: work.next_at,
        polling,
        rescan_at: latches.sweep_rescan_due,
    }
}

struct PassWork {
    now: u64,
    next_at: Option<u64>,
    polling: bool,
    rescan_at: Option<TokioInstant>,
}

/// When the attachment pass should next run on its own, after a run that
/// left nothing to repeat at once. A timed row is due at its second; one
/// already due that the pass could not take (no permit or slot free) waits
/// for the completion that frees one, or 15 s; polled work also runs every
/// 15 s, as the tick ran it; and the pass runs at least hourly, for what only
/// it notices, such as another connection's commits for the media sweep.
pub(super) fn next_pass_at(
    client: &AppClient,
    admission: &Admission,
) -> (TokioInstant, Option<u64>) {
    let work = pass_work(client, admission);
    let now = TokioInstant::now();
    let retry = now + super::schedule::RETRY_WHILE_OWED;
    let by_clock = [
        work.polling.then_some(retry),
        work.rescan_at,
        Some(now + HOUSEKEEPING_RECHECK_INTERVAL),
    ]
    .into_iter()
    .flatten()
    .min()
    .unwrap_or(retry);
    // A timed row's second is wall time on the scheduler's clock, which
    // tests may pin; carry its distance from now onto the wall clock the
    // schedule reads. The schedule turns one already due into a 15 s retry.
    let wall = work.next_at.map(|at| {
        if at <= work.now {
            0
        } else {
            crate::unix_now_seconds().saturating_add(at - work.now)
        }
    });
    (by_clock, wall)
}

/// The watchdog's read: whether the attachment pass has work due now.
pub(super) fn pass_owed_now(client: &AppClient, admission: &Admission) -> bool {
    let work = pass_work(client, admission);
    work.polling
        || work.next_at.is_some_and(|at| at <= work.now)
        || work.rescan_at.is_some_and(|at| at <= TokioInstant::now())
}

/// What the housekeeping job (the compaction and the housekeeping batch)
/// owes (mdk#2923 step B), which both its schedule and the watchdog read:
/// `poll` while a migration, the startup truncate, keep-media `more`, a
/// flagged compaction or a running batch needs the next look in 15 s, as the
/// tick gave it; `at` for the earliest deadline (the keep-media sweep, the
/// hourly recheck, a compaction retry), due now when not yet set (a fresh
/// worker); and `cleanup_changed` when this connection (`media_cleanup_epoch`)
/// or any account connection (`storage_work_media_cleanup`) deleted media rows
/// since the last batch. `None` when the batch cannot run (cursors frozen);
/// storage that cannot be opened polls, so the job retries.
struct HousekeepingWork {
    poll: bool,
    at: Option<TokioInstant>,
    cleanup_changed: bool,
}

fn housekeeping_work(
    client: &AppClient,
    admission: &Admission,
    maintenance_paused: bool,
) -> Option<HousekeepingWork> {
    use std::sync::atomic::Ordering;
    if client.app.inner.config.cursor_persistence == crate::CursorPersistence::Frozen {
        return None;
    }
    let now = TokioInstant::now();
    if maintenance_paused {
        let poll = admission
            .legacy_migration
            .as_ref()
            .is_some_and(|task| !task.is_finished())
            || admission.keep_media_more.load(Ordering::Acquire);
        return Some(HousekeepingWork {
            poll,
            at: Some(admission.keep_media_due.unwrap_or(now)),
            cleanup_changed: false,
        });
    }
    let Ok(storage) = client.app.account_storage(&client.state.label) else {
        // Look again in 15 s, as the attachment pass does on a failed read,
        // so a passing failure does not rest the job until an unrelated wake.
        return Some(HousekeepingWork {
            poll: true,
            at: None,
            cleanup_changed: false,
        });
    };
    let latches = &admission.latches;
    let compaction_flagged =
        !admission.compaction_attempted && admission.compaction_due.load(Ordering::Acquire);
    let poll = admission
        .legacy_migration
        .as_ref()
        .is_some_and(|task| !task.is_finished())
        || admission.keep_media_more.load(Ordering::Acquire)
        || latches.paused_interrupted.load(Ordering::Acquire)
        || !HousekeepingLatches::done(&latches.legacy_bodies_done)
        || !HousekeepingLatches::done(&latches.database_avatars_done)
        || !admission.startup_wal_settled.load(Ordering::Acquire)
        || (compaction_flagged && admission.compaction_retry_at.is_none());
    let at = [
        Some(admission.keep_media_due.unwrap_or(now)),
        Some(latches.recheck_due.unwrap_or(now)),
        admission.compaction_retry_at.filter(|_| compaction_flagged),
    ]
    .into_iter()
    .flatten()
    .min();
    // A failed read counts as a change, as the batch counts it.
    let storage_work_cleanup = client.app.storage_work_media_cleanup(&client.state.label);
    let cleanup_changed = storage.app_storage().media_cleanup_epoch().ok()
        != latches.batch_cleanup_seen
        || latches.batch_storage_work_seen != storage_work_cleanup;
    Some(HousekeepingWork {
        poll,
        at,
        cleanup_changed,
    })
}

/// Why the housekeeping job is due, for a test's failure message: which
/// poll flag holds, and its deadlines relative to now on the worker's clock.
#[cfg(test)]
pub(super) fn housekeeping_reason(client: &AppClient, admission: &Admission) -> String {
    use std::sync::atomic::Ordering;
    let now = TokioInstant::now();
    let until = |at: Option<TokioInstant>| {
        at.map(|at| {
            if at <= now {
                format!("-{:?}", now - at)
            } else {
                format!("+{:?}", at - now)
            }
        })
    };
    let latches = &admission.latches;
    format!(
        "migration_running={} keep_media_more={} legacy_bodies_owed={} \
         database_avatars_owed={} startup_wal_owed={} compaction_flagged={} \
         keep_media_due={:?} recheck_due={:?} compaction_retry={:?} \
         cleanup_epoch_changed={}, storage_work_cleanup_changed={}",
        admission
            .legacy_migration
            .as_ref()
            .is_some_and(|task| !task.is_finished()),
        admission.keep_media_more.load(Ordering::Acquire),
        !HousekeepingLatches::done(&latches.legacy_bodies_done),
        !HousekeepingLatches::done(&latches.database_avatars_done),
        !admission.startup_wal_settled.load(Ordering::Acquire),
        !admission.compaction_attempted && admission.compaction_due.load(Ordering::Acquire),
        until(admission.keep_media_due),
        until(latches.recheck_due),
        until(admission.compaction_retry_at),
        client
            .app
            .account_storage(&client.state.label)
            .map_or(true, |storage| {
                storage.app_storage().media_cleanup_epoch().ok() != latches.batch_cleanup_seen
            }),
        latches.batch_storage_work_seen
            != client.app.storage_work_media_cleanup(&client.state.label),
    )
}

/// Whether the "Keep media" retention sweep is already due right now (startup,
/// hourly deadline reached, or an earlier sweep hit its time budget).
pub(super) fn keep_media_due_now(client: &AppClient, admission: &Admission) -> bool {
    if client.app.inner.config.cursor_persistence == crate::CursorPersistence::Frozen {
        return false;
    }
    admission
        .keep_media_more
        .load(std::sync::atomic::Ordering::Acquire)
        || admission
            .keep_media_due
            .is_none_or(|due| due <= TokioInstant::now())
}

/// When the housekeeping job should next run on its own: in 15 s while it
/// polls or a deletion waits for a batch, else at its earliest deadline.
pub(super) fn next_housekeeping_at(
    client: &AppClient,
    admission: &Admission,
    maintenance_paused: bool,
) -> Option<TokioInstant> {
    let work = housekeeping_work(client, admission, maintenance_paused)?;
    let now = TokioInstant::now();
    let retry = now + super::schedule::RETRY_WHILE_OWED;
    [
        (work.poll || work.cleanup_changed).then_some(retry),
        work.at.map(|at| if at <= now { retry } else { at }),
    ]
    .into_iter()
    .flatten()
    .min()
}

/// The watchdog's read, from the same [`housekeeping_work`] its schedule
/// reads: whether the housekeeping job has work due now.
pub(super) fn housekeeping_owed_now(
    client: &AppClient,
    admission: &Admission,
    maintenance_paused: bool,
) -> bool {
    housekeeping_work(client, admission, maintenance_paused).is_some_and(|work| {
        work.poll || work.cleanup_changed || work.at.is_some_and(|at| at <= TokioInstant::now())
    })
}

/// The scheduler's clock. Tests may pin it per account directory to cross
/// readmission backoffs without sleeping; transfers, leases and publication
/// keep wall time.
#[cfg_attr(
    not(test),
    expect(unused_variables, reason = "only the test clock reads the client")
)]
fn scheduler_now(client: &AppClient) -> u64 {
    let now = crate::unix_now_seconds();
    #[cfg(test)]
    let now = test_clock::adjust(&client.app.account_dir(&client.state.label), now);
    now
}

#[expect(
    clippy::too_many_arguments,
    reason = "attachment maintenance takes client, runtime, audit sink, storage, and policy explicitly"
)]
fn maintain(
    client: &AppClient,
    shared: &RuntimeSharedServices,
    audit: &crate::media::audit::MediaAuditSink,
    admission: &mut Admission,
    storage: &SqliteAccountStorage,
    policy: &storage_sqlite::AttachmentDownloadPolicy,
    fetch_policy: storage_sqlite::AutomaticFetchPolicy,
    now: u64,
    store_identity: &[u8],
) -> Result<bool, AppError> {
    // Abandoned ciphertext expires even after automatic acquisition is disabled.
    let app_storage = storage.app_storage();
    let partials = app_storage.prune_attachment_partials(now, 64)?;
    let orphan_uploads = app_storage
        .prune_attachment_uploads(now, 64)
        .unwrap_or_else(|_| {
            tracing::warn!(target: "marmot_app::runtime", method = "outgoing_retention_prune",
            "optional outgoing retention cleanup deferred");
            0
        });
    let first_sweep = !admission.housekeeping_started;
    if first_sweep {
        admission.housekeeping_started = true;
        // Private file-transfer snapshots cannot be deleted by RAII after a
        // crash; sweep stale ones once per worker ownership (bounded, local).
        crate::media::file_transfer::sweep_stale_media_staging(
            &crate::media::file_transfer::media_staging_directory(&client.app, &client.state.label),
        );
        // Handoff copies an earlier process lent out cannot be released any
        // more; this process's live leases are spared.
        let handoffs = crate::media::handoff::handoff_directory(&client.app, &client.state.label);
        let cancel = admission.tasks.token();
        admission.tasks.spawn_blocking(move || {
            if !cancel.is_cancelled() {
                crate::media::handoff::wipe_stale(&handoffs);
            }
        });
    }
    // Reclaim whatever a crash left in the media store before new work.
    let storage_work_cleanup = client.app.storage_work_media_cleanup(&client.state.label);
    spawn_media_sweep(
        admission,
        &app_storage,
        client
            .app
            .account_media_store(&client.state.label, storage)?,
        storage_work_cleanup,
        first_sweep,
        shared.observer.performance(),
    );
    let expired = app_storage.prune_expired_attachment_acquisitions(now, 64)?;
    // Legacy uploads (bodies in SQLCipher) keep their own recovery until
    // they expire; file-backed ones promote through the media store.
    if app_storage
        .recover_attachment_uploads(now, 32, policy.retained_bytes)
        .is_err()
    {
        tracing::warn!(target: "marmot_app::runtime", method = "outgoing_retention_recovery",
            "optional outgoing retention recovery deferred");
    }
    spawn_upload_promotion(
        admission,
        storage.clone(),
        client
            .app
            .account_media_store(&client.state.label, storage)?,
        shared.attachment_updates.clone(),
        shared.observer.performance(),
    );
    let mode = client.app.inner.config.attachment_acquisition_mode;
    let resumed = if policy.automatic {
        let own_account_id_hex = client
            .app
            .account_home()
            .account(&client.state.label)?
            .account_id_hex;
        let host_allowed = fetch_policy.host_policy
            != storage_sqlite::AutoFetchHostPolicy::TrustedServersOnly
            || super::super::attachment_permission::deployment_has_usable_media_endpoint(
                &client.app.inner.config,
            );
        app_storage.resume_permitted_attachments_with_policy(
            now,
            shared
                .attachment_permissions
                .categories(store_identity, mode, fetch_policy),
            fetch_policy.sender_audience == storage_sqlite::AutoFetchSenderAudience::TrustedOnly,
            &own_account_id_hex,
            host_allowed,
        )?
    } else {
        0
    };
    let more = resumed == ATTACHMENT_ACQUISITION_BATCH_LIMIT
        || (policy.automatic
            && mode != crate::AttachmentAcquisitionMode::HostManaged
            && admit_demands_with_policy_with_audit(
                client,
                shared,
                audit,
                &app_storage,
                store_identity,
                policy.automatic,
                fetch_policy,
                now,
                client.app.inner.config.allow_loopback_blob_endpoints,
            )?)
        || expired == 64
        || partials == 64
        || orphan_uploads == 64;
    Ok(more)
}

pub(super) enum TransferPass<'a> {
    Scheduled(&'a AppClient),
    Startup(&'a mut AppClient),
}

impl std::ops::Deref for TransferPass<'_> {
    type Target = AppClient;

    fn deref(&self) -> &AppClient {
        match self {
            Self::Scheduled(client) => client,
            Self::Startup(client) => client,
        }
    }
}

pub(super) fn schedule(
    client: &AppClient,
    shared: &RuntimeSharedServices,
    http: &MediaHttpContext,
    admission: &mut Admission,
) -> Result<bool, AppError> {
    run_transfer_pass(TransferPass::Scheduled(client), shared, http, admission)
}

pub(super) fn run_transfer_pass(
    mut client: TransferPass<'_>,
    shared: &RuntimeSharedServices,
    http: &MediaHttpContext,
    admission: &mut Admission,
) -> Result<bool, AppError> {
    let held_permit = admission.permit.take();
    if client.app.cursor_persistence() == crate::CursorPersistence::Frozen {
        admission.waiting = None;
        return Ok(false);
    }
    let storage = client.app.account_storage(&client.state.label)?;
    let app_storage = storage.app_storage();
    let now = scheduler_now(&client);
    // Both passes share the ownership boundary. The first scheduled pass
    // must not reclaim a transfer started by its own startup pass.
    if !admission.attempts_reclaimed {
        if app_storage.resume_attachment_acquisitions(now, 64)? == 64 {
            return Ok(true);
        }
        // Heal pre-upgrade automatic rows stranded in state 4 with
        // untrusted_host_blocked=1 (and possibly stale permission_paused=1)
        // on accounts already configured for AllowSenderLocators in one
        // atomic statement.
        if app_storage.resume_untrusted_host_attachments_if_allowed(now)? > 0 {
            shared.attachment_updates.state_changed();
        }
        admission.attempts_reclaimed = true;
    }
    let policy = app_storage.attachment_download_policy(
        &super::super::attachment_controls::default_policy(&client.app.inner.config),
    )?;
    let store_identity = app_storage.attachment_store_identity()?;
    let own_account_id_hex = client
        .app
        .account_home()
        .account(&client.state.label)?
        .account_id_hex;
    // Capture the revocation epoch BEFORE reading durable policy so a concurrent
    // policy, trust, or network-class update cannot be bypassed by a stale read.
    let policy_epoch = shared
        .attachment_permissions
        .revocation_epoch(&store_identity);
    let fetch_policy = app_storage.automatic_fetch_policy()?;
    let full = matches!(client, TransferPass::Scheduled(_));
    let mode = client.app.inner.config.attachment_acquisition_mode;
    let automatic = full && policy.automatic;
    let more = full
        && maintain(
            &client,
            shared,
            &http.audit,
            admission,
            &storage,
            &policy,
            fetch_policy,
            now,
            &store_identity,
        )?;
    // Metadata and expiry maintenance continue when disk or network slots are full.
    // Admission never evicts an acquired asset and never increments attempts while paused.
    if http.permits.available_permits() <= 1 {
        admission.waiting = None;
        return Ok(more);
    }
    // Publish this account's limit before measuring, and read the bound
    // after: an admission concurrent with another account's then always has
    // the later of the two checks covering both transfers.
    shared
        .attachment_limit_bound
        .fetch_max(policy.transfer_limit, std::sync::atomic::Ordering::AcqRel);
    let free_measured = crate::media::attachment_resume::available_space(
        &client.app.account_dir(&client.state.label),
    )
    .ok();
    let limit_bound = shared
        .attachment_limit_bound
        .load(std::sync::atomic::Ordering::Acquire);
    // Jobs parked for disk space rejoin the due page only once the device can
    // publish them; their checkpoints make the readmitted attempt local work.
    // Unknown free space readmits nothing, as it admits nothing below.
    let readmitted = match free_measured {
        Some(free) => app_storage.readmit_storage_blocked_attachments(
            now,
            policy.disk_reserve,
            free,
            automatic,
            readmit_admission(&policy, free),
            |recorded| admission_need(policy.transfer_limit, recorded),
        )?,
        None => 0,
    };
    if readmitted > 0 {
        // Parked jobs leave StorageBlocked.
        shared.attachment_updates.state_changed();
    }
    let more = more || readmitted == ATTACHMENT_ACQUISITION_BATCH_LIMIT;
    let free = free_measured.unwrap_or(0);
    let candidates = app_storage.attachment_transfer_candidates(now, 32, automatic)?;
    if candidates.is_empty() {
        admission.waiting = None;
        return Ok(more);
    }
    let Some(mut background_permit) = held_permit else {
        if admission.waiting.is_none() {
            admission.waiting = Some(Box::pin(shared.attachment_transfer.clone().acquire_owned()));
        }
        return Ok(more);
    };
    let limit = crate::runtime::ATTACHMENT_TRANSFER_LIMIT;
    let Ok(permit) = http.permits.clone().try_acquire_owned() else {
        return Ok(more);
    };
    // Each pass starts one transfer. Once it is claimed (off the due page),
    // a later candidate asks the worker for another pass, which admits it
    // while global and HTTP capacity remain. A candidate that stays due must
    // not ask, or the next pass would select it again at once.
    let count = candidates.len();
    for (position, candidate) in candidates.into_iter().enumerate() {
        let started = more || position + 1 < count;
        let explicit = app_storage.attachment_request_is_explicit(&candidate)?;
        let max = if explicit {
            crate::MAX_FILE_MEDIA_CIPHERTEXT_BYTES
        } else {
            policy.transfer_limit
        };
        let Some(source) = app_storage.prepare_attachment_acquisition(&candidate, now)? else {
            continue;
        };
        let Some(reference) = reference(
            &source.slot,
            source.source_epoch,
            client.app.inner.config.allow_loopback_blob_endpoints,
        ) else {
            if app_storage.finish_attachment_preparation(&candidate, now, None)? {
                let group_id_hex = hex::decode(&source.group_id_hex).ok().map(hex::encode);
                record_pre_claim_download_audit(
                    &http.audit,
                    group_id_hex,
                    marmot_forensics::AttachmentDownloadStatus::TerminalFailure,
                    marmot_forensics::AttachmentFailureCategory::Validation,
                );
            }
            continue;
        };
        let group = match hex::decode(&source.group_id_hex) {
            Ok(bytes) => GroupId::new(bytes),
            Err(_) => {
                if app_storage.finish_attachment_preparation(&candidate, now, None)? {
                    record_pre_claim_download_audit(
                        &http.audit,
                        None,
                        marmot_forensics::AttachmentDownloadStatus::TerminalFailure,
                        marmot_forensics::AttachmentFailureCategory::Validation,
                    );
                }
                continue;
            }
        };
        if let TransferPass::Startup(client) = &mut client {
            if !explicit {
                continue;
            }
            client.open_read_state_unit();
            if !client.runtime.ensure_group_hydrated(&group)? {
                app_storage.defer_attachment_preparation(&candidate, now)?;
                continue;
            }
        }
        let permission = if !explicit {
            let blocked = shared
                .attachment_permissions
                .evaluate_automatic_attachment(
                    &app_storage,
                    &store_identity,
                    &own_account_id_hex,
                    &client.app.inner.config,
                    policy.automatic,
                    fetch_policy,
                    &reference.media_type,
                    &source.sender,
                )?;
            if blocked.is_some() {
                let parked = app_storage.park_attachment_permission(&candidate)?;
                shared.attachment_updates.state_changed();
                if parked {
                    record_pre_claim_download_audit(
                        &http.audit,
                        Some(hex::encode(group.as_slice())),
                        marmot_forensics::AttachmentDownloadStatus::Blocked,
                        marmot_forensics::AttachmentFailureCategory::PolicyBlocked,
                    );
                }
                continue;
            }
            let Some(lease) = shared.attachment_permissions.lease_if_unchanged(
                &store_identity,
                mode,
                fetch_policy,
                &reference.media_type,
                policy_epoch,
            ) else {
                let parked = app_storage.park_attachment_permission(&candidate)?;
                shared.attachment_updates.state_changed();
                if parked {
                    record_pre_claim_download_audit(
                        &http.audit,
                        Some(hex::encode(group.as_slice())),
                        marmot_forensics::AttachmentDownloadStatus::Blocked,
                        marmot_forensics::AttachmentFailureCategory::PolicyBlocked,
                    );
                }
                continue;
            };
            Some(lease)
        } else {
            None
        };
        let lease_until = now.saturating_add(if explicit {
            EXPLICIT_LEASE_SECONDS
        } else {
            LEASE_SECONDS
        });
        #[cfg(test)]
        let before_claim_gate = admission.before_claim_gate.clone();
        #[cfg(test)]
        let before_sqlite_claim_gate = admission.before_sqlite_claim_gate.clone();
        let claim = || -> Result<_, AppError> {
            #[cfg(test)]
            if let Some(gate) = before_claim_gate.as_ref() {
                gate.arrive_and_wait();
            }
            let run_claim =
                || -> Result<Option<storage_sqlite::AttachmentAcquisition>, AppError> {
                    #[cfg(test)]
                    if let Some(gate) = before_sqlite_claim_gate.as_ref() {
                        gate.arrive_and_wait();
                    }
                    if mode == crate::AttachmentAcquisitionMode::HostManaged && !explicit {
                        app_storage.enable_attachment_automatic_history(&candidate)?;
                    }
                    Ok(app_storage.claim_attachment_acquisition_matching(
                        &candidate,
                        now,
                        lease_until,
                        explicit,
                    )?)
                };
            let Some(job) = (match permission.as_ref() {
                Some(lease) => lease.while_allowed(run_claim)?,
                None => run_claim()?,
            }) else {
                return Ok(None);
            };
            let media = client
                .app
                .account_media_store(&client.state.label, &storage)?;
            Ok(Some((job, media)))
        };
        // Content another slot already retains needs no download: attach it
        // before the download-only gates (disk headroom for a new body,
        // source-key preparation) can defer or fail this job. The database
        // records the twin; the blocking task confirms its file is on disk.
        if app_storage.attachment_media_twin_recorded(&candidate)? {
            let Some((job, media)) = claim()? else {
                if !explicit
                    && (app_storage.attachment_request_is_explicit(&candidate)?
                        || permission.as_ref().is_some_and(|p| !p.allowed()))
                {
                    return Ok(true);
                }
                continue;
            };
            let storage = storage.clone();
            let updates = shared.attachment_updates.clone();
            // Claimed: the row leaves Queued.
            updates.state_changed();
            let tasks = http.tasks.clone();
            #[cfg(test)]
            let before_attach_gate = admission.before_attach_gate.clone();
            #[cfg(test)]
            let after_attach_superseded_gate = admission.after_attach_superseded_gate.clone();
            #[cfg(not(test))]
            let after_attach_superseded_gate = ();
            let started_at = Instant::now();
            let audit_sink = http.audit.clone();
            spawn_media_http(
                http,
                permit,
                async move {
                    let attached = {
                        let job = job.clone();
                        let cancel = tasks.token();
                        tasks.spawn_blocking(move || {
                            #[cfg(test)]
                            if let Some(gate) = before_attach_gate.as_ref() {
                                gate.arrive_and_wait();
                            }
                            if cancel.is_cancelled() {
                                ExistingBodyAttach::Missing
                            } else {
                                let outcome = attach_existing_body(
                                    &media,
                                    &storage.app_storage(),
                                    &job,
                                    after_attach_superseded_gate,
                                );
                                if outcome == ExistingBodyAttach::Attached {
                                    record_attachment_settlement_audit(
                                        &job,
                                        Some(AttachmentSettlementAudit {
                                            sink: audit_sink,
                                            started_at,
                                            observation: None,
                                        }),
                                        marmot_forensics::AttachmentDownloadStatus::Completed,
                                        None,
                                    );
                                }
                                outcome
                            }
                        })
                    };
                    let attached = attached.await.unwrap_or(ExistingBodyAttach::Missing);
                    let audit_recorded = attached == ExistingBodyAttach::Attached;
                    let result = match attach_existing_outcome(attached) {
                        Some(result) => result,
                        None => {
                            // The recorded file was gone and is now marked lost:
                            // retry through the ordinary download path.
                            Err(AttachmentDownloadFailure::Retry(AppError::BlobStore(
                                "retained attachment copy unavailable".to_owned(),
                            )))
                        }
                    };
                    // The twin is attached (Ready) or the job retries.
                    updates.state_changed();
                    MediaHttpCompletion::Attachment {
                        job: Box::new(job),
                        result,
                        background_permit,
                        started_at,
                        audit_observation: None,
                        audit_recorded,
                    }
                },
                |completion| completion,
            );
            return Ok(started);
        }
        // Downloads run concurrently only while free space covers every one
        // the runtime may run writing the most any account's automatic limit
        // allows: none of them then needs to know what the others still
        // write. An explicit download may be far larger than that limit, so it
        // always runs alone, as a tap did with the single slot. Running alone
        // holds every global permit, and admission measures free space with
        // nothing else in flight. When others are in flight, wait for all of
        // them in the semaphore's FIFO queue: candidates stay queued and due,
        // and the wait ends the moment the last one finishes, in any account.
        if background_permit.num_permits() < limit
            && (explicit || !concurrent_admission_fits(&policy, free, limit_bound))
        {
            match shared
                .attachment_transfer
                .clone()
                .try_acquire_many_owned((limit - background_permit.num_permits()) as u32)
            {
                Ok(rest) => background_permit.merge(rest),
                Err(_) => {
                    drop(background_permit);
                    admission.waiting = Some(Box::pin(
                        shared
                            .attachment_transfer
                            .clone()
                            .acquire_many_owned(limit as u32),
                    ));
                    return Ok(more);
                }
            }
        }
        // References do not declare a trustworthy size. Reserve the configured
        // automatic-sized object even for explicit work, then enforce actual
        // checkpoint/publication capacity as the transfer grows.
        let reservation = policy.transfer_limit;
        let recorded = app_storage.attachment_checkpoint_recorded(&candidate)?;
        if !capacity(&policy, reservation, recorded, free) {
            // Park it storage-blocked with what admission needs, rather than
            // a timer: readmission releases it once the device can fund it,
            // and it keeps its place meanwhile (mdk#3414).
            if app_storage.park_attachment_admission(
                &candidate,
                admission_need(reservation, recorded),
                now,
            )? {
                // The row is now StorageBlocked.
                shared.attachment_updates.state_changed();
                let category = if free_measured.is_some() {
                    marmot_forensics::AttachmentFailureCategory::StorageFull
                } else {
                    marmot_forensics::AttachmentFailureCategory::LocalIo
                };
                record_pre_claim_download_audit(
                    &http.audit,
                    Some(hex::encode(group.as_slice())),
                    marmot_forensics::AttachmentDownloadStatus::Blocked,
                    category,
                );
            }
            continue;
        }
        // Free disk is the only gate (mdk#2314): retained media has no byte
        // budget, so a full budget can no longer stall downloads.
        let Some(ciphertext_digest) = hex::decode(&reference.ciphertext_sha256)
            .ok()
            .and_then(|v| v.try_into().ok())
        else {
            if app_storage.finish_attachment_preparation(&candidate, now, None)? {
                record_pre_claim_download_audit(
                    &http.audit,
                    Some(hex::encode(group.as_slice())),
                    marmot_forensics::AttachmentDownloadStatus::TerminalFailure,
                    marmot_forensics::AttachmentFailureCategory::Validation,
                );
            }
            continue;
        };
        // Queued explicit work (Retry, download again) derives a missing
        // source-epoch key from the retained anchor; automatic work reads only
        // what projection and sync cached.
        let message = Some(source.message_id_hex.as_str());
        let allow_untrusted_locators = explicit
            || fetch_policy.host_policy == storage_sqlite::AutoFetchHostPolicy::AllowSenderLocators;
        let prepared = (|| {
            if explicit {
                client.cache_attachment_source_epoch_secret(
                    &group,
                    &source.message_id_hex,
                    &reference,
                )?;
            }
            client.prepare_background_attachment_download_for_message(
                &group,
                message,
                reference,
                max,
                allow_untrusted_locators,
            )
        })();
        let prepared = match prepared {
            Ok(Some(prepared)) => prepared,
            // Local readiness is not a failed transfer. Defer only this candidate,
            // preserving siblings and their attempts. The deferral streak is
            // bounded: material that never arrives fails the job, not the loop.
            not_ready => {
                if app_storage.defer_attachment_preparation(&candidate, now)? {
                    tracing::warn!(
                        target: "marmot_app::runtime",
                        method = "attachment_acquisition",
                        "attachment decryption material stayed unavailable; acquisition failed"
                    );
                    let category = match &not_ready {
                        Err(err) => crate::media::audit::classify_download_error(err),
                        Ok(_) => marmot_forensics::AttachmentFailureCategory::Crypto,
                    };
                    record_pre_claim_download_audit(
                        &http.audit,
                        Some(hex::encode(group.as_slice())),
                        marmot_forensics::AttachmentDownloadStatus::TerminalFailure,
                        category,
                    );
                }
                return Ok(more);
            }
        };
        // A source change replaces the asset token, and a concurrent tap flips
        // `explicit_request` from 0 to 1. `claim_attachment_acquisition_matching`
        // refuses stale automatic claims without charging an attempt so the
        // next pass admits the promoted row with explicit lease, size limit,
        // and exclusive permits.
        let Some((job, media)) = claim()? else {
            if !explicit
                && (app_storage.attachment_request_is_explicit(&candidate)?
                    || permission.as_ref().is_some_and(|p| !p.allowed()))
            {
                return Ok(true);
            }
            continue;
        };
        let resume = crate::media::attachment_resume::AttachmentResume {
            explicit_permission: Default::default(),
            storage: storage.clone(),
            job: job.clone(),
            ciphertext_digest,
            media: media.clone(),
            directory: client.app.account_dir(&client.state.label),
            policy: policy.clone(),
            automatic: !explicit,
            permission: permission.clone(),
            finishing: Default::default(),
            updates: Some(shared.attachment_updates.clone()),
            tasks: http.tasks.clone(),
        };
        let tasks = http.tasks.clone();
        #[cfg(test)]
        let before_attach_gate = admission.before_attach_gate.clone();
        #[cfg(test)]
        let after_attach_superseded_gate = admission.after_attach_superseded_gate.clone();
        #[cfg(not(test))]
        let after_attach_superseded_gate = ();
        let cancel = cancelled(
            tasks.clone(),
            storage.clone(),
            job.clone(),
            shared.attachment_cancellations.subscribe(),
            permission,
        );
        let updates = shared.attachment_updates.clone();
        let audit_observation = prepared.audit_observation();
        let audit_sink = http.audit.clone();
        let started_at = Instant::now();
        // Claimed: the row leaves Queued.
        updates.state_changed();
        spawn_media_http(
            http,
            permit,
            async move {
                let finishing = resume.finishing.clone();
                // Identical content already in the store is attached without
                // downloading; the check runs on the blocking pool.
                let reuse = {
                    let (media, storage, job) = (media, storage.clone(), job.clone());
                    let cancel = tasks.token();
                    tasks.spawn_blocking(move || {
                        #[cfg(test)]
                        if let Some(gate) = before_attach_gate.as_ref() {
                            gate.arrive_and_wait();
                        }
                        if cancel.is_cancelled() {
                            ExistingBodyAttach::Missing
                        } else {
                            let outcome = attach_existing_body(
                                &media,
                                &storage.app_storage(),
                                &job,
                                after_attach_superseded_gate,
                            );
                            if outcome == ExistingBodyAttach::Attached {
                                record_attachment_settlement_audit(
                                    &job,
                                    Some(AttachmentSettlementAudit {
                                        sink: audit_sink,
                                        started_at,
                                        observation: None,
                                    }),
                                    marmot_forensics::AttachmentDownloadStatus::Completed,
                                    None,
                                );
                            }
                            outcome
                        }
                    })
                };
                let reused = reuse.await.unwrap_or(ExistingBodyAttach::Missing);
                let audit_recorded = reused == ExistingBodyAttach::Attached;
                let result = match attach_existing_outcome(reused) {
                    Some(result) => result,
                    None => {
                        finish_or_cancel(prepared.run_acquisition(resume), cancel, finishing).await
                    }
                };
                // The attempt ended, with or without a body.
                updates.state_changed();
                MediaHttpCompletion::Attachment {
                    job: Box::new(job),
                    result,
                    background_permit,
                    started_at,
                    audit_observation,
                    audit_recorded,
                }
            },
            |completion| completion,
        );
        return Ok(started);
    }
    Ok(more)
}

/// Prefer a finished result over cancellation. Once verification starts its
/// receipt, let that finite local step return the body to the publication owner.
async fn finish_or_cancel<F, C, T>(
    download: F,
    cancel: C,
    finishing: Arc<std::sync::atomic::AtomicBool>,
) -> Result<T, AttachmentDownloadFailure>
where
    F: std::future::Future<Output = Result<T, AttachmentDownloadFailure>>,
    C: std::future::Future<Output = ()>,
{
    tokio::pin!(download);
    tokio::select! {
        biased;
        result = &mut download => result,
        _ = cancel => {
            if finishing.load(std::sync::atomic::Ordering::Acquire) {
                download.await
            } else {
                Err(AttachmentDownloadFailure::Retry(AppError::BlobStore("attachment transfer cancelled".to_owned())))
            }
        },
    }
}

#[cfg(test)]
type AttachSupersededGate = Option<Arc<HousekeepingBlockingGate>>;
#[cfg(not(test))]
type AttachSupersededGate = ();

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExistingBodyAttach {
    Attached,
    StillOwnedNeedsSettlement,
    Superseded,
    Missing,
}

/// Maps `attach_existing_body` results to an immediate transfer outcome when
/// the body is already retained, superseded by another owner/state, or still
/// owned in `state=1` and needing `fail_attachment_acquisition` settlement.
///
/// Both lease revocations (`set_automatic_fetch_policy`,
/// `begin_network_class_update`) and durable download-policy switches
/// (`set_attachment_download_policy`) set `permission_paused=1` in SQLite,
/// which makes `publication_superseded` return true. Checking whether this
/// attempt still owns an uncompleted `state=1` row (and failing closed to
/// settlement if that follow-up read errors) also covers a concurrent user tap
/// (`promote_attachment_demand` / `explicitly_retry_attachment`) clearing
/// `permission_paused=0` right after `Superseded`: routing
/// `StillOwnedNeedsSettlement` through `Retry` ensures
/// `fail_attachment_acquisition` atomically parks or reschedules the row
/// instead of leaving it stranded in `state=1` until lease expiry.
fn attach_existing_outcome(
    attached: ExistingBodyAttach,
) -> Option<Result<crate::client::AcquiredMediaBody, AttachmentDownloadFailure>> {
    match attached {
        ExistingBodyAttach::Attached => Some(Ok(crate::client::AcquiredMediaBody::Retained)),
        ExistingBodyAttach::Superseded => Some(Ok(crate::client::AcquiredMediaBody::Superseded)),
        ExistingBodyAttach::StillOwnedNeedsSettlement => {
            Some(Err(AttachmentDownloadFailure::Retry(AppError::BlobStore(
                "attachment transfer cancelled".to_owned(),
            ))))
        }
        ExistingBodyAttach::Missing => None,
    }
}

/// Checks whether `job` can reuse an identical ready file in `media` without
/// downloading, returning:
/// - [`ExistingBodyAttach::Attached`] when `job` attached to a ready file;
/// - [`ExistingBodyAttach::StillOwnedNeedsSettlement`] when
///   `publication_superseded` refused reuse while `job` still owns an
///   uncompleted `state=1` row (or the follow-up ownership read failed), so the
///   attempt must settle through `fail_attachment_acquisition`;
/// - [`ExistingBodyAttach::Superseded`] when `job` no longer owns an active
///   uncompleted row (cancelled, removed, completed, or reclaimed);
/// - [`ExistingBodyAttach::Missing`] when no reusable ready file is available,
///   so the caller must download or retry.
///
/// Blocking.
fn attach_existing_body(
    media: &AccountMediaStore,
    storage: &SqliteAppStorage,
    job: &AttachmentAcquisition,
    after_superseded_gate: AttachSupersededGate,
) -> ExistingBodyAttach {
    #[cfg(not(test))]
    let () = after_superseded_gate;
    let Ok(digest) = job.plaintext_digest() else {
        return ExistingBodyAttach::Missing;
    };
    let clock = crate::unix_now_seconds;
    match media.attach_existing(
        &storage.attachment_publication(job, &clock),
        Category::Retained,
        &digest,
    ) {
        Ok(Some(
            media_store::PublishOutcome::Existing(_) | media_store::PublishOutcome::Published(_),
        )) => ExistingBodyAttach::Attached,
        Ok(Some(media_store::PublishOutcome::Superseded)) => {
            #[cfg(test)]
            if let Some(gate) = after_superseded_gate.as_ref() {
                gate.arrive_and_wait();
            }
            if storage
                .attachment_attempt_still_owned_uncompleted(job)
                .unwrap_or(true)
            {
                ExistingBodyAttach::StillOwnedNeedsSettlement
            } else {
                ExistingBodyAttach::Superseded
            }
        }
        Ok(None) | Err(_) => ExistingBodyAttach::Missing,
    }
}

pub(super) struct AttachmentSettlementAudit<'a> {
    pub(super) sink: crate::media::audit::MediaAuditSink,
    pub(super) started_at: Instant,
    pub(super) observation: Option<&'a crate::media::audit::DownloadObservationHandle>,
}

/// Finishes a job inline. Blocking when it carries a body: production only
/// calls it with failures and runs bodies through
/// `complete_acquired_stored_with_audit` on the blocking pool.
#[cfg(test)]
pub(super) fn complete_acquired(
    client: &AppClient,
    job: &AttachmentAcquisition,
    result: Result<crate::client::AcquiredMediaBody, AttachmentDownloadFailure>,
) -> Result<(), AppError> {
    complete_acquired_with_audit(client, job, result, None)
}

pub(super) fn complete_acquired_with_audit(
    client: &AppClient,
    job: &AttachmentAcquisition,
    result: Result<crate::client::AcquiredMediaBody, AttachmentDownloadFailure>,
    audit: Option<AttachmentSettlementAudit<'_>>,
) -> Result<(), AppError> {
    let storage = client.app.account_storage(&client.state.label)?;
    let media = client
        .app
        .account_media_store(&client.state.label, &storage)?;
    let fallback = super::super::attachment_controls::default_policy(&client.app.inner.config);
    complete_acquired_stored_with_audit(
        &storage,
        &media,
        &fallback,
        &client.app.account_dir(&client.state.label),
        job,
        result,
        &|| false,
        audit,
    )
}

/// Headroom a job records when the disk filled while publishing a
/// `plaintext`-byte body. The target is the `required` space a retried
/// attempt needs beyond the reserve in the worker's frame, but never less
/// than the free space measured at the refusal plus one more body:
/// readmission then waits until the volume has actually gained room, rather
/// than refetching onto the same full disk whenever free space looked
/// sufficient. `held` is staging this attempt still occupies at the
/// measurement, which the worker frame does not.
fn full_disk_headroom(
    directory: &std::path::Path,
    policy: &storage_sqlite::AttachmentDownloadPolicy,
    plaintext: u64,
    required: u64,
    held: u64,
) -> u64 {
    match crate::media::attachment_resume::available_space(directory) {
        Ok(free) => required.max(
            free.saturating_add(held)
                .saturating_sub(policy.disk_reserve)
                .saturating_add(plaintext),
        ),
        Err(_) => required,
    }
}

fn record_pre_claim_download_audit(
    audit_sink: &crate::media::audit::MediaAuditSink,
    group_id_hex: Option<String>,
    outcome: marmot_forensics::AttachmentDownloadStatus,
    failure_category: marmot_forensics::AttachmentFailureCategory,
) {
    if let Some(audit) =
        crate::media::audit::AttachmentAuditRecorder::new_optional(audit_sink.clone(), group_id_hex)
    {
        audit.record_download(None, outcome, Some(failure_category), None, 0, 0);
    }
}

fn record_attachment_settlement_audit(
    job: &AttachmentAcquisition,
    audit: Option<AttachmentSettlementAudit<'_>>,
    outcome: marmot_forensics::AttachmentDownloadStatus,
    failure_category: Option<marmot_forensics::AttachmentFailureCategory>,
) {
    let Some(audit) = audit else {
        return;
    };
    let Some(recorder) =
        crate::media::audit::AttachmentAuditRecorder::new(audit.sink, job.group_id_hex.clone())
    else {
        return;
    };
    let obs = crate::media::audit::snapshot_download_observation(audit.observation);
    // Counts prior persisted `attempts` before this claim (`claimed_attempt - 1`,
    // captured before settlement can refund the current attempt). Storage-blocked
    // parks and delayed trusted-copy waits refund `attempts`, while ordinary
    // in-flight permission pauses intentionally retain `attempts` for retry
    // backoff (refunding `acquisition_attempts` instead).
    let retry_count = job.claimed_attempt.saturating_sub(1);
    let category = match outcome {
        marmot_forensics::AttachmentDownloadStatus::Completed => None,
        _ => failure_category.or_else(|| obs.effective_failure_category()),
    };
    recorder.record_download(
        obs.endpoint_url,
        outcome,
        category,
        obs.http_status,
        retry_count,
        crate::media::audit::elapsed_ms(audit.started_at),
    );
}

fn audit_status_from_settlement(
    settlement: storage_sqlite::AttachmentAcquisitionSettlement,
) -> Option<marmot_forensics::AttachmentDownloadStatus> {
    match settlement {
        storage_sqlite::AttachmentAcquisitionSettlement::LostLease => None,
        storage_sqlite::AttachmentAcquisitionSettlement::Requeued
        | storage_sqlite::AttachmentAcquisitionSettlement::RetryScheduled => {
            Some(marmot_forensics::AttachmentDownloadStatus::RetryableFailure)
        }
        storage_sqlite::AttachmentAcquisitionSettlement::PermissionPaused
        | storage_sqlite::AttachmentAcquisitionSettlement::Blocked => {
            Some(marmot_forensics::AttachmentDownloadStatus::Blocked)
        }
        storage_sqlite::AttachmentAcquisitionSettlement::TerminalFailure => {
            Some(marmot_forensics::AttachmentDownloadStatus::TerminalFailure)
        }
    }
}

/// Publishes a downloaded body into the media store and records the job's
/// outcome. Blocking: run it on the blocking pool.
#[expect(
    clippy::too_many_arguments,
    reason = "settlement commits media store publication, durable status, and optional forensic audit"
)]
pub(super) fn complete_acquired_stored_with_audit(
    storage: &SqliteAccountStorage,
    media: &AccountMediaStore,
    fallback: &storage_sqlite::AttachmentDownloadPolicy,
    directory: &std::path::Path,
    job: &AttachmentAcquisition,
    result: Result<crate::client::AcquiredMediaBody, AttachmentDownloadFailure>,
    cancelled: &dyn Fn() -> bool,
    audit: Option<AttachmentSettlementAudit<'_>>,
) -> Result<(), AppError> {
    let app = storage.app_storage();
    let now = crate::unix_now_seconds();
    let obs_category = audit.as_ref().and_then(|a| {
        crate::media::audit::snapshot_download_observation(a.observation)
            .effective_failure_category()
    });
    let body = match result {
        Ok(crate::client::AcquiredMediaBody::Retained) => {
            record_attachment_settlement_audit(
                job,
                audit,
                marmot_forensics::AttachmentDownloadStatus::Completed,
                None,
            );
            return Ok(());
        }
        Ok(crate::client::AcquiredMediaBody::Superseded) => return Ok(()),
        Ok(body) => body,
        Err(ref failure @ AttachmentDownloadFailure::Retry(_)) => {
            let settlement =
                app.fail_attachment_acquisition(job, Some(retry_at(&app, job, now)))?;
            if let Some(status) = audit_status_from_settlement(settlement) {
                let category = if settlement
                    == storage_sqlite::AttachmentAcquisitionSettlement::PermissionPaused
                {
                    marmot_forensics::AttachmentFailureCategory::PolicyBlocked
                } else {
                    crate::media::audit::classify_download_failure(failure, obs_category)
                };
                record_attachment_settlement_audit(job, audit, status, Some(category));
            }
            return Ok(());
        }
        Err(AttachmentDownloadFailure::SizeLimit(_, limit)) => {
            let settlement = app.block_attachment_size_policy(job, limit, now)?;
            if let Some(status) = audit_status_from_settlement(settlement) {
                record_attachment_settlement_audit(
                    job,
                    audit,
                    status,
                    Some(marmot_forensics::AttachmentFailureCategory::PolicyBlocked),
                );
            }
            return Ok(());
        }
        Err(AttachmentDownloadFailure::UntrustedHost {
            missing_on_trusted, ..
        }) => {
            let settlement =
                app.block_attachment_untrusted_host_with_wait(job, now, missing_on_trusted)?;
            if let Some(status) = audit_status_from_settlement(settlement) {
                let category = if settlement
                    == storage_sqlite::AttachmentAcquisitionSettlement::PermissionPaused
                {
                    marmot_forensics::AttachmentFailureCategory::PolicyBlocked
                } else {
                    obs_category
                        .unwrap_or(marmot_forensics::AttachmentFailureCategory::PolicyBlocked)
                };
                record_attachment_settlement_audit(job, audit, status, Some(category));
            }
            return Ok(());
        }
        // Disk, not the network, is the blocker: park with the checkpoint until
        // free space covers the reserve or the user retries, never on a timer.
        Err(AttachmentDownloadFailure::StorageBlocked { headroom }) => {
            let settlement = app.block_attachment_storage(job, headroom, now)?;
            if let Some(status) = audit_status_from_settlement(settlement) {
                let category = if settlement
                    == storage_sqlite::AttachmentAcquisitionSettlement::PermissionPaused
                {
                    marmot_forensics::AttachmentFailureCategory::PolicyBlocked
                } else {
                    marmot_forensics::AttachmentFailureCategory::StorageFull
                };
                record_attachment_settlement_audit(job, audit, status, Some(category));
            }
            return Ok(());
        }
        Err(
            ref failure @ (AttachmentDownloadFailure::Stop(_)
            | AttachmentDownloadFailure::MissingBlob(_)
            | AttachmentDownloadFailure::FileRequired),
        ) => {
            let settlement = app.fail_attachment_acquisition(job, None)?;
            if let Some(status) = audit_status_from_settlement(settlement) {
                let category = if settlement
                    == storage_sqlite::AttachmentAcquisitionSettlement::PermissionPaused
                {
                    marmot_forensics::AttachmentFailureCategory::PolicyBlocked
                } else {
                    crate::media::audit::classify_download_failure(failure, obs_category)
                };
                record_attachment_settlement_audit(job, audit, status, Some(category));
            }
            return Ok(());
        }
    };
    let policy = app.attachment_download_policy(fallback)?;
    let digest = job.plaintext_digest()?;
    let clock = crate::unix_now_seconds;
    let target = app.attachment_publication(job, &clock);
    // A retried attempt of either sink needs its store file and whatever of
    // its ciphertext is not checkpointed: the checkpoint stays on disk, a
    // file body's staging does not. That staging is held until the headroom
    // is measured below.
    let saved = app
        .attachment_checkpoint_recorded(&job.reference)
        .ok()
        .flatten()
        .unwrap_or(0);
    let (published, len, held, staged) = match body {
        crate::client::AcquiredMediaBody::File(mut file) => {
            let len = file.plaintext_len;
            let published = match file.plaintext_reader() {
                Ok(mut reader) => media.publish(
                    &target,
                    Category::Retained,
                    &mut reader,
                    len,
                    digest,
                    now,
                    cancelled,
                ),
                Err(_) => Err(MediaError::Io(std::io::ErrorKind::InvalidData)),
            };
            let held = file.ciphertext.staged_bytes();
            (published, len, held, Some(file))
        }
        crate::client::AcquiredMediaBody::Memory(result) => {
            let plaintext = zeroize::Zeroizing::new(result.plaintext);
            let len = plaintext.len() as u64;
            let published = media.publish(
                &target,
                Category::Retained,
                &mut std::io::Cursor::new(&plaintext[..]),
                len,
                digest,
                now,
                cancelled,
            );
            (published, len, 0, None)
        }
        crate::client::AcquiredMediaBody::Retained
        | crate::client::AcquiredMediaBody::Superseded => return Ok(()),
    };
    match published {
        // Published or reused: the store and the job agree.
        Ok(
            media_store::PublishOutcome::Published(_) | media_store::PublishOutcome::Existing(_),
        ) => {
            record_attachment_settlement_audit(
                job,
                audit,
                marmot_forensics::AttachmentDownloadStatus::Completed,
                None,
            );
        }
        // Superseded: the job was cancelled, removed, or completed by another
        // owner while this attempt ran; do not log it as Completed.
        Ok(media_store::PublishOutcome::Superseded) => {}
        Err(MediaError::InvalidBody(_)) => {
            let settlement = app.fail_attachment_acquisition(job, None)?;
            if let Some(status) = audit_status_from_settlement(settlement) {
                let category = if settlement
                    == storage_sqlite::AttachmentAcquisitionSettlement::PermissionPaused
                {
                    marmot_forensics::AttachmentFailureCategory::PolicyBlocked
                } else {
                    marmot_forensics::AttachmentFailureCategory::IntegrityMismatch
                };
                record_attachment_settlement_audit(job, audit, status, Some(category));
            }
        }
        // The disk (or database) is full: park, never retry on a timer.
        Err(MediaError::Capacity) => {
            let required = media_store::DiskPolicy::download_need(len, saved);
            let headroom = full_disk_headroom(directory, &policy, len, required, held);
            let settlement = app.block_attachment_storage(job, headroom, now)?;
            if let Some(status) = audit_status_from_settlement(settlement) {
                let category = if settlement
                    == storage_sqlite::AttachmentAcquisitionSettlement::PermissionPaused
                {
                    marmot_forensics::AttachmentFailureCategory::PolicyBlocked
                } else {
                    marmot_forensics::AttachmentFailureCategory::StorageFull
                };
                record_attachment_settlement_audit(job, audit, status, Some(category));
            }
        }
        // Shutting down: the durable lease lets the next worker resume it.
        Err(MediaError::Closed) => {}
        Err(MediaError::Cancelled) => {
            let settlement =
                app.fail_attachment_acquisition(job, Some(retry_at(&app, job, now)))?;
            if let Some(status) = audit_status_from_settlement(settlement) {
                let category = if settlement
                    == storage_sqlite::AttachmentAcquisitionSettlement::PermissionPaused
                {
                    marmot_forensics::AttachmentFailureCategory::PolicyBlocked
                } else {
                    marmot_forensics::AttachmentFailureCategory::Cancelled
                };
                record_attachment_settlement_audit(job, audit, status, Some(category));
            }
        }
        Err(MediaError::Io(_)) => {
            let settlement =
                app.fail_attachment_acquisition(job, Some(retry_at(&app, job, now)))?;
            if let Some(status) = audit_status_from_settlement(settlement) {
                let category = if settlement
                    == storage_sqlite::AttachmentAcquisitionSettlement::PermissionPaused
                {
                    marmot_forensics::AttachmentFailureCategory::PolicyBlocked
                } else {
                    marmot_forensics::AttachmentFailureCategory::LocalIo
                };
                record_attachment_settlement_audit(job, audit, status, Some(category));
            }
        }
        Err(_) => {
            let settlement =
                app.fail_attachment_acquisition(job, Some(retry_at(&app, job, now)))?;
            if let Some(status) = audit_status_from_settlement(settlement) {
                let category = if settlement
                    == storage_sqlite::AttachmentAcquisitionSettlement::PermissionPaused
                {
                    marmot_forensics::AttachmentFailureCategory::PolicyBlocked
                } else {
                    marmot_forensics::AttachmentFailureCategory::Staging
                };
                record_attachment_settlement_audit(job, audit, status, Some(category));
            }
        }
    }
    // Only now, with the job's outcome recorded: a published job's wire file
    // goes (its row went with the publication), staging is deleted.
    if let Some(file) = staged {
        file.ciphertext.finish();
    }
    Ok(())
}

#[cfg(test)]
fn complete(
    client: &AppClient,
    job: &AttachmentAcquisition,
    result: Result<MediaDownloadResult, AttachmentDownloadFailure>,
) -> Result<(), AppError> {
    complete_acquired(
        client,
        job,
        result.map(crate::client::AcquiredMediaBody::Memory),
    )
}

/// Per-account-directory pinned scheduler clocks for tests, read by
/// [`scheduler_now`].
#[cfg(test)]
pub(super) mod test_clock {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    static CLOCKS: Mutex<BTreeMap<PathBuf, u64>> = Mutex::new(BTreeMap::new());

    /// Pin the scheduler for `root` and everything beneath it at `at`, so due
    /// times compare exactly.
    pub(crate) fn set_now(root: &Path, at: u64) {
        CLOCKS.lock().unwrap().insert(root.to_path_buf(), at);
    }
    /// Return `root` to wall time.
    pub(crate) fn clear(root: &Path) {
        CLOCKS.lock().unwrap().remove(root);
    }
    /// The scheduler's reading for `path` when wall time is `now`.
    pub(super) fn adjust(path: &Path, now: u64) -> u64 {
        CLOCKS
            .lock()
            .unwrap()
            .iter()
            .find(|(root, _)| path.starts_with(root))
            .map_or(now, |(_, at)| *at)
    }
}

#[cfg(test)]
mod tests;

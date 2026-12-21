use crate::error::{DirectoryError, blocking_directory_task};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use sha2::{Digest, Sha256};

use cgka_traits::TransportEndpoint;
use tokio::sync::{mpsc, oneshot};
use tokio::task::{AbortHandle, JoinHandle, JoinSet};
use tokio::time::Instant;

use super::Directory;
use super::observer::DirectoryObserver;
use super::published_records::KEY_PACKAGE_READ_PAGE;
use super::records::MUTE_LIST_KIND;
use super::resources::{BlockListSink, DirectoryResources};
use crate::{KIND_NOSTR_CONTACT_LIST, KIND_NOSTR_METADATA};
use transport_nostr::{
    DirectoryEventQuery, DirectoryRelayPlaneEvent, DirectorySyncBatch, DirectorySyncPlan,
    MarmotRelayPlane, VerifiedDirectoryRelayEventRecord,
};
use transport_nostr_adapter::{
    KIND_MARMOT_INBOX_RELAY_LIST, KIND_MARMOT_KEY_PACKAGE, KIND_NIP65_RELAY_LIST,
};

pub(crate) const DIRECTORY_SYNC_USER_BATCH_SIZE: usize = 200;
const DIRECTORY_INGEST_BATCH_SIZE: usize = 64;
const DIRECTORY_RECOVERY_INITIAL_BACKOFF: Duration = Duration::from_secs(2);
const DIRECTORY_RECOVERY_MAX_BACKOFF: Duration = Duration::from_secs(60);
const DIRECTORY_RECOVERY_HEALTHY_WINDOW: Duration = Duration::from_secs(30);

/// Records synced for every known directory user (local or transitively
/// discovered). Contact lists are deliberately excluded here: subscribing to
/// kind-3 for transitively discovered users and persisting every followed
/// pubkey would turn directory sync into an unbounded social-graph crawler
/// (mdk#687). See [`DIRECTORY_SYNC_LOCAL_ACCOUNT_KINDS`].
pub(crate) const DIRECTORY_SYNC_KINDS: &[u64] = &[
    KIND_NOSTR_METADATA,
    KIND_NIP65_RELAY_LIST,
    KIND_MARMOT_INBOX_RELAY_LIST,
    KIND_MARMOT_KEY_PACKAGE,
];

/// Records synced for the app's own local accounts. These are bounded by the
/// number of signed-in local identities, so following their contact lists does
/// not amplify: their follows feed search/discovery without scheduling new
/// contact-list subscriptions for the discovered users.
pub(crate) const DIRECTORY_SYNC_LOCAL_ACCOUNT_KINDS: &[u64] = &[
    MUTE_LIST_KIND,
    KIND_NOSTR_METADATA,
    KIND_NOSTR_CONTACT_LIST,
    KIND_NIP65_RELAY_LIST,
    KIND_MARMOT_INBOX_RELAY_LIST,
    KIND_MARMOT_KEY_PACKAGE,
];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DirectorySyncRunSummary {
    pub(crate) watched_user_count: usize,
    pub(crate) active_subscriptions: usize,
    pub(crate) subscriptions_created: usize,
    pub(crate) subscriptions_removed: usize,
}

#[derive(Clone)]
pub struct DirectorySyncHandle {
    commands: mpsc::Sender<DirectorySyncCommand>,
    abort: AbortHandle,
    rebuild_queued: Arc<AtomicBool>,
}

pub enum DirectorySyncCommand {
    Rebuild {
        respond: Option<oneshot::Sender<Result<DirectorySyncRunSummary, String>>>,
    },
    Shutdown,
}

type RebuildResponder = oneshot::Sender<Result<DirectorySyncRunSummary, String>>;

#[derive(Debug, Default, PartialEq, Eq)]
struct DirectoryRecoveryRebuildQueue {
    active: bool,
    pending: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ActiveSync {
    Idle,
    Normal,
    Recovery,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RecoverySchedule {
    Idle,
    /// Lag arrived while an active sync was running, before any armed deadline
    /// came due.
    PendingAfterActive,
    Armed(Instant),
    DueNow,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SyncKind {
    Normal,
    Recovery,
}

#[derive(Debug, PartialEq, Eq)]
struct DirectorySyncState {
    active: ActiveSync,
    pending_normal: bool,
    recovery: RecoverySchedule,
    recovery_delay: Duration,
    last_recovery_finished_at: Option<Instant>,
}

impl Default for DirectorySyncState {
    fn default() -> Self {
        Self {
            active: ActiveSync::Idle,
            pending_normal: false,
            recovery: RecoverySchedule::Idle,
            recovery_delay: DIRECTORY_RECOVERY_INITIAL_BACKOFF,
            last_recovery_finished_at: None,
        }
    }
}

impl DirectorySyncState {
    fn request_normal(&mut self) -> Option<SyncKind> {
        if self.active == ActiveSync::Idle {
            self.active = ActiveSync::Normal;
            Some(SyncKind::Normal)
        } else {
            self.pending_normal = true;
            None
        }
    }

    fn request_recovery(&mut self, now: Instant) {
        if matches!(self.recovery, RecoverySchedule::Idle) {
            if self.active == ActiveSync::Idle {
                self.arm_recovery(now);
            } else {
                self.recovery = RecoverySchedule::PendingAfterActive;
            }
        }
    }

    fn arm_recovery(&mut self, now: Instant) {
        if self.last_recovery_finished_at.is_some_and(|finished| {
            now.saturating_duration_since(finished) >= DIRECTORY_RECOVERY_HEALTHY_WINDOW
        }) {
            self.recovery_delay = DIRECTORY_RECOVERY_INITIAL_BACKOFF;
        }
        let delay = self.recovery_delay.min(DIRECTORY_RECOVERY_MAX_BACKOFF);
        self.recovery = RecoverySchedule::Armed(now + delay);
    }

    fn on_recovery_deadline(&mut self) -> Option<SyncKind> {
        match self.recovery {
            RecoverySchedule::Armed(_) => {
                if self.active == ActiveSync::Idle {
                    Some(self.start_recovery())
                } else {
                    self.recovery = RecoverySchedule::DueNow;
                    None
                }
            }
            RecoverySchedule::Idle
            | RecoverySchedule::PendingAfterActive
            | RecoverySchedule::DueNow => None,
        }
    }

    fn start_recovery(&mut self) -> SyncKind {
        self.active = ActiveSync::Recovery;
        self.recovery = RecoverySchedule::Idle;
        self.last_recovery_finished_at = None;
        self.recovery_delay = self
            .recovery_delay
            .saturating_mul(2)
            .min(DIRECTORY_RECOVERY_MAX_BACKOFF);
        SyncKind::Recovery
    }

    fn complete(&mut self, succeeded: bool, now: Instant) -> Option<SyncKind> {
        let finished = std::mem::replace(&mut self.active, ActiveSync::Idle);
        // Record completion across both success and failure so a quiet window
        // resets backoff even after earlier offline failures, while rapid retries
        // continue doubling toward the cap.
        if finished == ActiveSync::Recovery {
            self.last_recovery_finished_at = Some(now);
            if !succeeded && matches!(self.recovery, RecoverySchedule::Idle) {
                self.recovery = RecoverySchedule::PendingAfterActive;
            }
        }
        if std::mem::take(&mut self.pending_normal) {
            self.active = ActiveSync::Normal;
            return Some(SyncKind::Normal);
        }
        match self.recovery {
            RecoverySchedule::DueNow => Some(self.start_recovery()),
            RecoverySchedule::PendingAfterActive => {
                self.arm_recovery(now);
                None
            }
            RecoverySchedule::Idle | RecoverySchedule::Armed(_) => None,
        }
    }

    fn recovery_deadline(&self) -> Option<Instant> {
        match self.recovery {
            RecoverySchedule::Armed(deadline) => Some(deadline),
            RecoverySchedule::Idle
            | RecoverySchedule::PendingAfterActive
            | RecoverySchedule::DueNow => None,
        }
    }
}

struct DirectorySyncTask {
    responders: Vec<RebuildResponder>,
    handle: JoinHandle<Result<DirectorySyncRunSummary, DirectoryError>>,
}

impl Drop for DirectorySyncTask {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

#[derive(Default)]
struct DirectorySyncScheduler {
    state: DirectorySyncState,
    task: Option<DirectorySyncTask>,
    pending_responders: Vec<RebuildResponder>,
}

impl DirectorySyncScheduler {
    fn has_active(&self) -> bool {
        self.task.is_some()
    }

    fn recovery_deadline(&self) -> Option<Instant> {
        self.state.recovery_deadline()
    }

    fn request_normal<R: DirectoryResources + DirectoryObserver + BlockListSink>(
        &mut self,
        respond: Option<RebuildResponder>,
        directory: &Directory<R>,
        relay_plane: &MarmotRelayPlane,
    ) {
        match self.state.request_normal() {
            Some(kind) => {
                self.spawn_task(kind, respond.into_iter().collect(), directory, relay_plane);
            }
            None => {
                if let Some(respond) = respond {
                    self.pending_responders.push(respond);
                }
            }
        }
    }

    fn request_recovery(&mut self, now: Instant) {
        self.state.request_recovery(now);
    }

    fn on_recovery_deadline<R: DirectoryResources + DirectoryObserver + BlockListSink>(
        &mut self,
        directory: &Directory<R>,
        relay_plane: &MarmotRelayPlane,
    ) {
        if let Some(kind) = self.state.on_recovery_deadline() {
            self.spawn_task(kind, Vec::new(), directory, relay_plane);
        }
    }

    fn complete<R: DirectoryResources + DirectoryObserver + BlockListSink>(
        &mut self,
        join_result: Result<
            Result<DirectorySyncRunSummary, DirectoryError>,
            tokio::task::JoinError,
        >,
        directory: &Directory<R>,
        relay_plane: &MarmotRelayPlane,
        now: Instant,
    ) {
        let mut task = self
            .task
            .take()
            .expect("active sync task must exist when completing");
        let reply = match join_result {
            Ok(result) => result.map_err(|err| err.to_string()),
            Err(join_err) => Err(DirectoryError::BlockingTask(join_err.to_string()).to_string()),
        };
        let succeeded = reply.is_ok();
        if !succeeded && self.state.active == ActiveSync::Recovery {
            tracing::warn!(
                target: "nostr_directory::sync",
                method = "run_directory_sync_worker",
                "directory lag recovery batch pass failed",
            );
        }
        for responder in std::mem::take(&mut task.responders) {
            let _ = responder.send(reply.clone());
        }
        if let Some(next_kind) = self.state.complete(succeeded, now) {
            let responders = match next_kind {
                SyncKind::Normal => std::mem::take(&mut self.pending_responders),
                SyncKind::Recovery => Vec::new(),
            };
            self.spawn_task(next_kind, responders, directory, relay_plane);
        }
    }

    fn spawn_task<R: DirectoryResources + DirectoryObserver + BlockListSink>(
        &mut self,
        kind: SyncKind,
        responders: Vec<RebuildResponder>,
        directory: &Directory<R>,
        relay_plane: &MarmotRelayPlane,
    ) {
        let handle = match kind {
            SyncKind::Normal => tokio::spawn(run_directory_sync_once(
                directory.clone(),
                relay_plane.clone(),
            )),
            SyncKind::Recovery => tokio::spawn(run_directory_recovery_once(
                directory.clone(),
                relay_plane.clone(),
            )),
        };
        self.task = Some(DirectorySyncTask { responders, handle });
    }

    fn shutdown(&mut self) {
        drop(self.task.take());
        self.pending_responders.clear();
    }
}

// Coalesced block-list fetches and live adoption are owned by the directory
// worker, but never park its event-drain loop on an account's mutation lock.
struct BlockListReconcileTask(JoinHandle<()>);

impl Drop for BlockListReconcileTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn request_block_reconcile<R: DirectoryResources + DirectoryObserver + BlockListSink>(
    directory: &Directory<R>,
    queue: &mut DirectoryRecoveryRebuildQueue,
    task: &mut Option<BlockListReconcileTask>,
) {
    if queue.request() {
        *task = Some(BlockListReconcileTask(tokio::spawn(
            directory.resources.reconcile_block_lists(),
        )));
    }
}

impl DirectoryRecoveryRebuildQueue {
    /// Queue one recovery rebuild, coalescing any further requests while a
    /// rebuild is active into at most one follow-up pass.
    fn request(&mut self) -> bool {
        if self.active {
            self.pending = true;
            false
        } else {
            self.active = true;
            true
        }
    }

    /// Complete the active pass and report whether one coalesced follow-up
    /// pass must start.
    fn complete(&mut self) -> bool {
        debug_assert!(self.active);
        if self.pending {
            self.pending = false;
            true
        } else {
            self.active = false;
            false
        }
    }
}

/// Build a sync plan over the app's local accounts and the broader set of
/// known directory users. The plan's type belongs to the relay plane; the
/// batching policy below is the app's.
///
/// `local_account_ids` are the app's own signed-in identities; they sync
/// the full [`DIRECTORY_SYNC_LOCAL_ACCOUNT_KINDS`] including contact lists.
/// `known_user_ids` are every known directory user (including the local
/// accounts); the non-local subset syncs only [`DIRECTORY_SYNC_KINDS`],
/// which omits contact lists so transitively discovered users cannot feed
/// new kind-3 subscriptions back into the plan (mdk#687).
pub(crate) fn plan_directory_sync(
    endpoints: Vec<TransportEndpoint>,
    local_account_ids: Vec<String>,
    known_user_ids: Vec<String>,
    since: Option<u64>,
) -> DirectorySyncPlan {
    plan_directory_sync_with_batch_size(
        endpoints,
        local_account_ids,
        known_user_ids,
        since,
        DIRECTORY_SYNC_USER_BATCH_SIZE,
    )
}

fn plan_directory_sync_with_batch_size(
    mut endpoints: Vec<TransportEndpoint>,
    mut local_account_ids: Vec<String>,
    mut known_user_ids: Vec<String>,
    since: Option<u64>,
    batch_size: usize,
) -> DirectorySyncPlan {
    endpoints.sort();
    endpoints.dedup();
    local_account_ids.sort();
    local_account_ids.dedup();
    known_user_ids.sort();
    known_user_ids.dedup();

    // Non-local known users only get the contact-list-free kinds. Local
    // accounts are handled in their own batches with the full kind set, so
    // drop them from the remote group to avoid duplicate authors/kinds.
    let remote_user_ids = known_user_ids
        .iter()
        .filter(|account_id| !local_account_ids.contains(account_id))
        .cloned()
        .collect::<Vec<_>>();

    let batch_size = batch_size.max(1);
    let mut batches = Vec::new();
    extend_directory_sync_batches(
        &mut batches,
        "local",
        &local_account_ids,
        DIRECTORY_SYNC_LOCAL_ACCOUNT_KINDS,
        None,
        since,
        batch_size,
    );
    extend_directory_sync_batches(
        &mut batches,
        "users",
        &remote_user_ids,
        DIRECTORY_SYNC_KINDS,
        None,
        since,
        batch_size,
    );

    // Regular kind-5 events are unbounded per author. Keep them out of the
    // replaceable-kind batches and require the KeyPackage kind hint.
    for (group, account_ids) in [
        ("local-deletions", &local_account_ids),
        ("users-deletions", &remote_user_ids),
    ] {
        extend_directory_sync_batches(
            &mut batches,
            group,
            account_ids,
            &[5],
            Some(('k', KIND_MARMOT_KEY_PACKAGE.to_string())),
            since,
            batch_size,
        );
    }

    DirectorySyncPlan {
        endpoints,
        watched_user_count: local_account_ids.len() + remote_user_ids.len(),
        batches,
    }
}

fn extend_directory_sync_batches(
    batches: &mut Vec<DirectorySyncBatch>,
    group: &str,
    account_ids: &[String],
    kinds: &[u64],
    reference: Option<(char, String)>,
    since: Option<u64>,
    batch_size: usize,
) {
    for (index, authors) in account_ids.chunks(batch_size).enumerate() {
        let authors = authors.to_vec();
        batches.push(DirectorySyncBatch {
            subscription_id: directory_subscription_id(group, index, &authors),
            authors,
            kinds: kinds.to_vec(),
            reference: reference.clone(),
            since,
        });
    }
}

impl DirectorySyncHandle {
    pub(crate) fn spawn<R: DirectoryResources + DirectoryObserver + BlockListSink>(
        directory: Directory<R>,
        relay_plane: MarmotRelayPlane,
    ) -> Self {
        let (commands, command_rx) = mpsc::channel(32);
        let directory_events = relay_plane.subscribe_directory_events();
        let rebuild_queued = Arc::new(AtomicBool::new(false));
        let task = tokio::spawn(run_directory_sync_worker(
            directory,
            relay_plane,
            command_rx,
            directory_events,
            rebuild_queued.clone(),
        ));
        let abort = task.abort_handle();
        Self {
            commands,
            abort,
            rebuild_queued,
        }
    }

    pub(crate) fn request_rebuild(&self) {
        if self.rebuild_queued.swap(true, Ordering::SeqCst) {
            return;
        }
        match self
            .commands
            .try_send(DirectorySyncCommand::Rebuild { respond: None })
        {
            Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => {}
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.rebuild_queued.store(false, Ordering::SeqCst);
            }
        }
    }

    pub async fn request_rebuild_and_wait(
        &self,
    ) -> Result<DirectorySyncRunSummary, DirectoryError> {
        let (respond, response) = oneshot::channel();
        self.commands
            .send(DirectorySyncCommand::Rebuild {
                respond: Some(respond),
            })
            .await
            .map_err(|_| DirectoryError::TransportClosed)?;
        response
            .await
            .map_err(|_| DirectoryError::TransportClosed)?
            .map_err(DirectoryError::RelayDirectory)
    }

    pub async fn shutdown(&self) {
        let _ = self.commands.send(DirectorySyncCommand::Shutdown).await;
        self.abort.abort();
    }

    /// Whether a background rebuild is queued and not yet taken by the worker.
    #[cfg(any(test, feature = "test-support"))]
    pub fn rebuild_queued(&self) -> bool {
        self.rebuild_queued.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    pub(crate) fn from_parts_for_unit_test(
        commands: mpsc::Sender<DirectorySyncCommand>,
        abort: AbortHandle,
    ) -> Self {
        Self {
            commands,
            abort,
            rebuild_queued: Arc::new(AtomicBool::new(false)),
        }
    }

    #[cfg(test)]
    pub(crate) fn clear_rebuild_queued_for_unit_test(&self) {
        self.rebuild_queued.store(false, Ordering::SeqCst);
    }
}

pub async fn run_directory_sync_worker<
    R: DirectoryResources + DirectoryObserver + BlockListSink,
>(
    directory: Directory<R>,
    relay_plane: MarmotRelayPlane,
    mut commands: mpsc::Receiver<DirectorySyncCommand>,
    mut directory_events: tokio::sync::broadcast::Receiver<DirectoryRelayPlaneEvent>,
    rebuild_queued: Arc<AtomicBool>,
) {
    let mut sync_scheduler = DirectorySyncScheduler::default();
    let mut block_rebuilds = DirectoryRecoveryRebuildQueue::default();
    let mut block_task: Option<BlockListReconcileTask> = None;
    // JoinSet aborts all remaining adoption tasks when the worker is dropped.
    let mut block_adoptions = JoinSet::new();
    const MAX_BLOCK_ADOPTIONS: usize = 32;
    loop {
        let recovery_deadline = sync_scheduler.recovery_deadline();
        tokio::select! {
            command = commands.recv() => {
                match command {
                    Some(DirectorySyncCommand::Rebuild { respond }) => {
                        rebuild_queued.store(false, Ordering::SeqCst);
                        request_block_reconcile(&directory, &mut block_rebuilds, &mut block_task);
                        sync_scheduler.request_normal(respond, &directory, &relay_plane);
                    }
                    Some(DirectorySyncCommand::Shutdown) | None => {
                        sync_scheduler.shutdown();
                        return;
                    }
                }
            }
            sync_result = async {
                let task = sync_scheduler
                    .task
                    .as_mut()
                    .expect("sync task is present when this select arm is enabled");
                (&mut task.handle).await
            }, if sync_scheduler.has_active() => {
                sync_scheduler.complete(sync_result, &directory, &relay_plane, Instant::now());
            }
            () = async {
                let deadline = recovery_deadline
                    .expect("recovery deadline is present when this select arm is enabled");
                tokio::time::sleep_until(deadline).await;
            }, if recovery_deadline.is_some() => {
                sync_scheduler.on_recovery_deadline(&directory, &relay_plane);
            }
            block_result = async {
                (&mut block_task.as_mut().expect("enabled while task is present").0).await
            }, if block_task.is_some() => {
                block_task = None;
                if block_result.is_err() {
                    tracing::warn!(target: "nostr_directory::sync", method = "run_directory_sync_worker", "block list reconciliation task failed");
                }
                if block_rebuilds.complete() {
                    block_task = Some(BlockListReconcileTask(tokio::spawn(directory.resources.reconcile_block_lists())));
                }
            }
            adoption = block_adoptions.join_next(), if !block_adoptions.is_empty() => {
                if !matches!(adoption, Some(Ok(Ok(())))) {
                    tracing::warn!(target: "nostr_directory::sync", method = "run_directory_sync_worker", "block list event adoption failed");
                }
            }
            event = directory_events.recv() => {
                let mut batch = Vec::new();
                let mut need_recovery = false;
                let mut closed = false;
                let mut next = Some(event);
                for _ in 0..DIRECTORY_INGEST_BATCH_SIZE {
                    let current = match next.take() {
                        Some(current) => current,
                        None => match directory_events.try_recv() {
                            Ok(event) => Ok(event),
                            Err(tokio::sync::broadcast::error::TryRecvError::Empty) => break,
                            Err(tokio::sync::broadcast::error::TryRecvError::Lagged(skipped)) => {
                                Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped))
                            }
                            Err(tokio::sync::broadcast::error::TryRecvError::Closed) => {
                                closed = true;
                                break;
                            }
                        },
                    };
                    if handle_directory_plane_event(
                        current,
                        &directory,
                        &mut block_rebuilds,
                        &mut block_task,
                        &mut block_adoptions,
                        MAX_BLOCK_ADOPTIONS,
                        &mut batch,
                        &mut need_recovery,
                    ) {
                        closed = true;
                        break;
                    }
                }
                if need_recovery {
                    request_block_reconcile(&directory, &mut block_rebuilds, &mut block_task);
                    sync_scheduler.request_recovery(Instant::now());
                }
                if !batch.is_empty() {
                    let directory = directory.clone();
                    let _ = blocking_directory_task(move || {
                        directory.ingest_verified_directory_relay_events(batch);
                        Ok(())
                    })
                    .await;
                }
                if closed {
                    sync_scheduler.shutdown();
                    return;
                }
            }
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "the event loop's mutable state is borrowed field by field"
)]
fn handle_directory_plane_event<R: DirectoryResources + DirectoryObserver + BlockListSink>(
    event: Result<DirectoryRelayPlaneEvent, tokio::sync::broadcast::error::RecvError>,
    directory: &Directory<R>,
    block_rebuilds: &mut DirectoryRecoveryRebuildQueue,
    block_task: &mut Option<BlockListReconcileTask>,
    block_adoptions: &mut JoinSet<Result<(), DirectoryError>>,
    max_block_adoptions: usize,
    batch: &mut Vec<VerifiedDirectoryRelayEventRecord>,
    need_recovery: &mut bool,
) -> bool {
    match event {
        Ok(DirectoryRelayPlaneEvent::Record(record)) => {
            if record.event().kind == MUTE_LIST_KIND {
                if block_adoptions.len() < max_block_adoptions {
                    block_adoptions.spawn(
                        directory
                            .resources
                            .adopt_block_list_event(record.into_record().event),
                    );
                } else {
                    // Bound queued decryptions. A complete owned-account
                    // relay fetch recovers the current replacements.
                    request_block_reconcile(directory, block_rebuilds, block_task);
                }
            } else {
                if record.event().kind == KIND_MARMOT_KEY_PACKAGE {
                    directory
                        .resources
                        .account_key_package_published(&record.event().pubkey);
                }
                batch.push(record);
            }
            false
        }
        Ok(DirectoryRelayPlaneEvent::RecoveryRequired)
        | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
            *need_recovery = true;
            false
        }
        Err(tokio::sync::broadcast::error::RecvError::Closed) => true,
    }
}

fn recovery_queries_for_batch(batch: &DirectorySyncBatch) -> Vec<DirectoryEventQuery> {
    if batch.authors.is_empty() {
        return Vec::new();
    }
    // Background directory sync is a best-effort cache warmer over
    // `default_relays` (authoritative per-author lossless KeyPackage/deletion
    // reads run on demand in `member_key_packages` / `key_package_recovery`).
    // Fetching via `fetch_directory_events_with_completion` avoids cross-relay
    // limit truncation, while `KEY_PACKAGE_READ_PAGE` (500) stays above
    // `DIRECTORY_SYNC_USER_BATCH_SIZE` (200) for replaceable-kind batches and
    // matches `published_records::key_package_queries`.
    let limit = KEY_PACKAGE_READ_PAGE.max(batch.authors.len());
    if batch.kinds == [5]
        && batch.reference.as_ref() == Some(&('k', KIND_MARMOT_KEY_PACKAGE.to_string()))
    {
        return vec![DirectoryEventQuery::key_package_deletions(
            batch.authors.clone(),
            limit,
        )];
    }
    batch
        .kinds
        .iter()
        .copied()
        .filter(|kind| *kind != MUTE_LIST_KIND)
        .map(|kind| DirectoryEventQuery::new(kind, batch.authors.clone(), limit))
        .collect()
}

async fn run_directory_sync_once<R: DirectoryResources + DirectoryObserver + BlockListSink>(
    directory: Directory<R>,
    relay_plane: MarmotRelayPlane,
) -> Result<DirectorySyncRunSummary, DirectoryError> {
    let plan = blocking_directory_task(move || directory.directory_sync_plan()).await?;
    let watched_user_count = plan.watched_user_count;
    let subscriptions = relay_plane
        .sync_directory_user_subscriptions(plan, false)
        .await
        .map_err(DirectoryError::RelayDirectory)?;
    Ok(DirectorySyncRunSummary {
        watched_user_count,
        active_subscriptions: subscriptions.active_subscriptions,
        subscriptions_created: subscriptions.subscriptions_created,
        subscriptions_removed: subscriptions.subscriptions_removed,
    })
}

async fn run_directory_recovery_once<R: DirectoryResources + DirectoryObserver + BlockListSink>(
    directory: Directory<R>,
    relay_plane: MarmotRelayPlane,
) -> Result<DirectorySyncRunSummary, DirectoryError> {
    let plan = blocking_directory_task({
        let directory = directory.clone();
        move || directory.directory_sync_plan()
    })
    .await?;
    let watched_user_count = plan.watched_user_count;
    let endpoints = plan.endpoints.clone();
    let queries = plan
        .batches
        .iter()
        .flat_map(recovery_queries_for_batch)
        .collect::<Vec<_>>();
    // Refresh live subscription diffs without forcing healthy subscriptions to
    // tear down and replay into the lossy broadcast channel.
    let subscriptions = relay_plane
        .sync_directory_user_subscriptions(plan, false)
        .await
        .map_err(DirectoryError::RelayDirectory)?;
    if !endpoints.is_empty() && !queries.is_empty() {
        // Run all recovery queries in a single `fetch_directory_events_with_completion`
        // call so each relay opens at most one WebSocket connection and reuses it
        // across 3-filter REQ chunks.
        let outcome = relay_plane
            .fetch_directory_events_with_completion(endpoints, queries)
            .await
            .map_err(DirectoryError::RelayDirectory)?;
        for chunk in outcome.records.chunks(DIRECTORY_INGEST_BATCH_SIZE) {
            let chunk = chunk.to_vec();
            for record in &chunk {
                if record.event.kind == KIND_MARMOT_KEY_PACKAGE {
                    directory
                        .resources
                        .account_key_package_published(&record.event.pubkey);
                }
            }
            let directory = directory.clone();
            blocking_directory_task(move || {
                directory.ingest_directory_relay_events(chunk);
                Ok(())
            })
            .await?;
        }
        // Best-effort cache warming: retry when no configured relay completed
        // cleanly and fewer than one page arrived, while accepting a 500-event
        // page cap or partial healthy-relay answer without spinning every 60s.
        if outcome.complete_endpoints.is_empty() && outcome.records.len() < KEY_PACKAGE_READ_PAGE {
            return Err(DirectoryError::RelayDirectory(
                "directory lag recovery incomplete across all endpoints".into(),
            ));
        }
    }
    Ok(DirectorySyncRunSummary {
        watched_user_count,
        active_subscriptions: subscriptions.active_subscriptions,
        subscriptions_created: subscriptions.subscriptions_created,
        subscriptions_removed: subscriptions.subscriptions_removed,
    })
}

fn directory_subscription_id(group: &str, index: usize, authors: &[String]) -> String {
    let mut hasher = Sha256::new();
    hasher.update((group.len() as u64).to_be_bytes());
    hasher.update(group.as_bytes());
    for author in authors {
        hasher.update((author.len() as u64).to_be_bytes());
        hasher.update(author.as_bytes());
    }
    let digest = hex::encode(hasher.finalize());
    format!("directory_{group}_{index}_{}", &digest[..16])
}

/// The sync worker has one owner: `DirectoryState`'s handle slot. A store
/// write asks the same slot's worker to rebuild.
impl<R: DirectoryResources + DirectoryObserver + BlockListSink> Directory<R> {
    /// The running sync worker, spawned on first use.
    pub fn sync_worker(&self) -> DirectorySyncHandle {
        let mut slot = self
            .state
            .sync_handle
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(handle) = slot.as_ref() {
            return handle.clone();
        }
        let handle = DirectorySyncHandle::spawn(self.clone(), self.relay_plane.clone());
        *slot = Some(handle.clone());
        handle
    }
}

impl<R> Directory<R> {
    /// Take the running sync worker so the caller can shut it down. Later
    /// store writes find no worker to poke.
    pub fn take_sync_worker(&self) -> Option<DirectorySyncHandle> {
        self.state
            .sync_handle
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account_id(value: u8) -> String {
        format!("{value:064x}")
    }

    #[test]
    fn sync_plan_chunks_known_users_with_privacy_safe_ids() {
        let users = vec![account_id(3), account_id(1), account_id(2), account_id(1)];

        let plan = plan_directory_sync_with_batch_size(
            vec![
                TransportEndpoint("wss://relay.example".to_owned()),
                TransportEndpoint("wss://relay.example".to_owned()),
            ],
            Vec::new(),
            users,
            Some(100),
            2,
        );

        assert_eq!(
            plan.endpoints,
            vec![TransportEndpoint("wss://relay.example".to_owned())]
        );
        assert_eq!(plan.watched_user_count, 3);
        assert_eq!(plan.batches.len(), 4);
        assert_eq!(plan.batches[0].authors, vec![account_id(1), account_id(2)]);
        assert_eq!(plan.batches[1].authors, vec![account_id(3)]);
        assert_eq!(plan.batches[0].kinds, DIRECTORY_SYNC_KINDS);
        assert_eq!(plan.batches[0].since, Some(100));
        for batch in &plan.batches[2..] {
            assert_eq!(batch.kinds, [5]);
            assert_eq!(
                batch.reference,
                Some(('k', KIND_MARMOT_KEY_PACKAGE.to_string()))
            );
            assert_eq!(batch.since, Some(100));
        }
        assert!(!plan.batches[0].subscription_id.contains(&account_id(1)));
        assert_ne!(
            plan.batches[0].subscription_id,
            plan.batches[1].subscription_id
        );
    }

    #[test]
    fn sync_plan_omits_contact_list_for_non_local_known_users() {
        let local = account_id(1);
        let remote = account_id(2);

        let plan = plan_directory_sync_with_batch_size(
            vec![TransportEndpoint("wss://relay.example".to_owned())],
            vec![local.clone()],
            vec![local.clone(), remote.clone()],
            None,
            200,
        );

        let local_batch = plan
            .batches
            .iter()
            .find(|batch| batch.authors == vec![local.clone()])
            .expect("local account should be watched");
        let remote_batch = plan
            .batches
            .iter()
            .find(|batch| batch.authors == vec![remote.clone()])
            .expect("non-local known user should be watched");

        assert!(local_batch.kinds.contains(&KIND_NOSTR_CONTACT_LIST));
        assert!(
            !remote_batch.kinds.contains(&KIND_NOSTR_CONTACT_LIST),
            "non-local known users must not be subscribed to kind-3 contact lists"
        );
        assert!(remote_batch.kinds.contains(&KIND_NOSTR_METADATA));
        assert!(remote_batch.kinds.contains(&KIND_MARMOT_KEY_PACKAGE));
        // The local account must not also appear in a remote (contact-list-free)
        // One regular local batch and one deletion batch; no remote batch may
        // repeat the local author.
        assert_eq!(
            plan.batches
                .iter()
                .filter(|batch| batch.authors.contains(&local))
                .count(),
            2
        );
    }

    #[test]
    fn recovery_rebuild_queue_coalesces_to_one_follow_up_pass() {
        let mut rebuilds = DirectoryRecoveryRebuildQueue::default();

        assert!(rebuilds.request(), "the first request starts a rebuild");
        assert!(!rebuilds.request(), "an active rebuild absorbs a request");
        assert!(!rebuilds.request(), "more requests stay coalesced");
        assert!(
            rebuilds.complete(),
            "completion starts exactly one coalesced follow-up"
        );
        assert!(
            !rebuilds.complete(),
            "the follow-up completes without another queued pass"
        );
        assert!(
            rebuilds.request(),
            "a later independent recovery can start normally"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn background_rebuild_requests_are_coalesced_until_worker_takes_command() {
        let (commands, mut rx) = mpsc::channel(32);
        let task = tokio::spawn(std::future::pending::<()>());
        let handle = DirectorySyncHandle {
            commands,
            abort: task.abort_handle(),
            rebuild_queued: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        };

        handle.request_rebuild();
        handle.request_rebuild();

        assert!(matches!(
            rx.try_recv(),
            Ok(DirectorySyncCommand::Rebuild { respond: None })
        ));
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));

        handle
            .rebuild_queued
            .store(false, std::sync::atomic::Ordering::SeqCst);
        handle.request_rebuild();
        assert!(matches!(
            rx.try_recv(),
            Ok(DirectorySyncCommand::Rebuild { respond: None })
        ));

        task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn full_rebuild_channel_coalesces_with_pending_foreground_rebuild() {
        let (commands, mut rx) = mpsc::channel(1);
        let task = tokio::spawn(std::future::pending::<()>());
        let (respond, _response) = oneshot::channel();
        commands
            .try_send(DirectorySyncCommand::Rebuild {
                respond: Some(respond),
            })
            .expect("foreground rebuild should fill the one-command channel");
        let handle = DirectorySyncHandle {
            commands,
            abort: task.abort_handle(),
            rebuild_queued: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        };

        handle.request_rebuild();
        assert!(
            handle
                .rebuild_queued
                .load(std::sync::atomic::Ordering::SeqCst),
            "a full command channel should keep the coalescing flag set until an existing rebuild runs"
        );
        handle.request_rebuild();

        assert!(matches!(
            rx.try_recv(),
            Ok(DirectorySyncCommand::Rebuild { respond: Some(_) })
        ));
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));

        task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn recovery_backoff_doubles_to_cap_and_resets_after_healthy_window() {
        let mut state = DirectorySyncState::default();
        let mut cursor = Instant::now();

        state.request_recovery(cursor);
        let first = state.recovery_deadline().expect("first recovery armed");
        assert_eq!(first - cursor, DIRECTORY_RECOVERY_INITIAL_BACKOFF);
        // Repeated lag while armed must keep the original deadline.
        state.request_recovery(cursor + Duration::from_secs(1));
        assert_eq!(state.recovery_deadline(), Some(first));

        // Consecutive recoveries within the healthy window double up to 60s.
        let mut expected = DIRECTORY_RECOVERY_INITIAL_BACKOFF;
        cursor = first;
        for _ in 0..8 {
            assert_eq!(state.on_recovery_deadline(), Some(SyncKind::Recovery));
            cursor += Duration::from_millis(50);
            assert_eq!(state.complete(true, cursor), None);
            assert_eq!(state.recovery_deadline(), None);
            expected = (expected * 2).min(DIRECTORY_RECOVERY_MAX_BACKOFF);
            state.request_recovery(cursor);
            let next = state.recovery_deadline().expect("next recovery armed");
            assert_eq!(next - cursor, expected);
            cursor = next;
        }
        assert_eq!(expected, DIRECTORY_RECOVERY_MAX_BACKOFF);

        // Surviving a healthy window without new lag resets backoff back to 2s,
        // even after an earlier failed recovery (`complete` always updates completion time).
        assert_eq!(state.on_recovery_deadline(), Some(SyncKind::Recovery));
        let failed_at = cursor + Duration::from_millis(50);
        assert_eq!(state.complete(false, failed_at), None);
        assert!(state.recovery_deadline().is_some());
        assert_eq!(state.on_recovery_deadline(), Some(SyncKind::Recovery));
        let settled_at = failed_at + Duration::from_millis(50);
        assert_eq!(state.complete(true, settled_at), None);
        assert_eq!(state.recovery_deadline(), None);
        let after_quiet = settled_at + DIRECTORY_RECOVERY_HEALTHY_WINDOW;
        state.request_recovery(after_quiet);
        let reset = state.recovery_deadline().expect("reset recovery armed");
        assert_eq!(reset - after_quiet, DIRECTORY_RECOVERY_INITIAL_BACKOFF);

        // Failed recovery automatically re-arms with doubled backoff (`4s -> 8s`)
        // without needing any second lag notification, then clears on success.
        cursor = reset;
        assert_eq!(state.on_recovery_deadline(), Some(SyncKind::Recovery));
        cursor += Duration::from_millis(50);
        assert_eq!(state.complete(false, cursor), None);
        let retry_1 = state
            .recovery_deadline()
            .expect("failed recovery self-rearms");
        assert_eq!(retry_1 - cursor, Duration::from_secs(4));

        assert_eq!(state.on_recovery_deadline(), Some(SyncKind::Recovery));
        cursor = retry_1 + Duration::from_millis(50);
        assert_eq!(state.complete(false, cursor), None);
        let retry_2 = state
            .recovery_deadline()
            .expect("second failed recovery self-rearms");
        assert_eq!(retry_2 - cursor, Duration::from_secs(8));

        assert_eq!(state.on_recovery_deadline(), Some(SyncKind::Recovery));
        assert_eq!(
            state.complete(true, retry_2 + Duration::from_millis(50)),
            None
        );
        assert_eq!(state.recovery_deadline(), None);
    }

    #[tokio::test(start_paused = true)]
    async fn sync_scheduler_prioritizes_normal_and_coalesces_backed_off_recovery() {
        let mut state = DirectorySyncState::default();
        let t0 = Instant::now();

        // Lag schedules backed-off recovery instead of starting immediately.
        state.request_recovery(t0);
        assert_eq!(state.recovery_deadline(), Some(t0 + Duration::from_secs(2)));

        // Explicit normal rebuild runs right away without clearing pending recovery.
        assert_eq!(state.request_normal(), Some(SyncKind::Normal));
        // Recovery deadline firing during normal rebuild queues recovery for completion.
        assert_eq!(state.on_recovery_deadline(), None);
        assert_eq!(
            state.complete(true, t0 + Duration::from_secs(2)),
            Some(SyncKind::Recovery)
        );

        // Additional lag while recovery is active schedules the doubled backoff (4s)
        // only once the active recovery finishes.
        let t_active = t0 + Duration::from_secs(2);
        state.request_recovery(t_active);
        assert_eq!(state.recovery_deadline(), None);
        let t_done = t_active + Duration::from_millis(100);
        assert_eq!(state.complete(true, t_done), None);
        assert_eq!(
            state.recovery_deadline(),
            Some(t_done + Duration::from_secs(4))
        );
    }

    #[test]
    fn recovery_queries_for_batch_maps_directory_and_deletion_batches_without_mute_lists() {
        let authors = vec![account_id(1), account_id(2)];
        let local_batch = DirectorySyncBatch {
            subscription_id: "directory_local_0_x".into(),
            authors: authors.clone(),
            kinds: DIRECTORY_SYNC_LOCAL_ACCOUNT_KINDS.to_vec(),
            reference: None,
            since: None,
        };
        let local_queries = recovery_queries_for_batch(&local_batch);
        let mut kinds: Vec<_> = local_queries.iter().map(|query| query.kind).collect();
        kinds.sort_unstable();
        let mut expected = [
            KIND_NOSTR_METADATA,
            KIND_NOSTR_CONTACT_LIST,
            KIND_NIP65_RELAY_LIST,
            KIND_MARMOT_INBOX_RELAY_LIST,
            KIND_MARMOT_KEY_PACKAGE,
        ];
        expected.sort_unstable();
        assert_eq!(kinds, expected);
        for query in &local_queries {
            assert_eq!(query.authors, authors);
            assert_eq!(query.reference, None);
            assert_eq!(query.limit, KEY_PACKAGE_READ_PAGE.max(authors.len()));
        }

        let deletion_batch = DirectorySyncBatch {
            subscription_id: "directory_users-deletions_0_y".into(),
            authors: authors.clone(),
            kinds: vec![5],
            reference: Some(('k', KIND_MARMOT_KEY_PACKAGE.to_string())),
            since: None,
        };
        assert_eq!(
            recovery_queries_for_batch(&deletion_batch),
            vec![DirectoryEventQuery::key_package_deletions(
                authors.clone(),
                KEY_PACKAGE_READ_PAGE.max(authors.len()),
            )]
        );
    }
}

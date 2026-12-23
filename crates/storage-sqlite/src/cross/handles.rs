//! The one place that turns the account handle into the app handle.

use crate::{
    SqliteAccountStorage, SqliteAppStorage, SqliteResultExt, TransportReconciliationRoute,
};
use cgka_traits::storage::{StorageError, StorageResult};
use rusqlite::{Connection, functions::FunctionFlags, types::ValueRef};
use std::borrow::Cow;
use std::cell::Cell;
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, LazyLock, Mutex, Weak,
    atomic::{AtomicU64, Ordering},
};

const STATUS_ROUTE_LOG_CAP: usize = 512;

/// Process-local watermark for route-scoped recovery status changes across the
/// ledger tables that feed `catching_up` status (`account_recovery_coverage`,
/// `account_recovery_coverage_goals`, `account_recovery_unit_spans`,
/// `account_recovery_units`, and `account_recovery_epoch_gaps`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RecoveryStatusMark {
    generation: u64,
    all_revision: u64,
}

struct RouteChangeLog<K> {
    generation: u64,
    all_revision: u64,
    evicted_through: u64,
    entries: VecDeque<(u64, K)>,
}

impl<K> Default for RouteChangeLog<K> {
    fn default() -> Self {
        Self {
            generation: 0,
            all_revision: 0,
            evicted_through: 0,
            entries: VecDeque::new(),
        }
    }
}

impl<K: Ord + Clone> RouteChangeLog<K> {
    fn mark(&self) -> RecoveryStatusMark {
        RecoveryStatusMark {
            generation: self.generation,
            all_revision: self.all_revision,
        }
    }

    fn record_key(&mut self, key: K) {
        self.generation = self.generation.saturating_add(1);
        let generation = self.generation;
        if let Some(last) = self.entries.back_mut()
            && last.1 == key
        {
            last.0 = generation;
            return;
        }
        self.entries.push_back((generation, key));
        if self.entries.len() > STATUS_ROUTE_LOG_CAP
            && let Some((evicted_generation, _)) = self.entries.pop_front()
        {
            self.evicted_through = self.evicted_through.max(evicted_generation);
        }
    }

    fn record_all(&mut self) {
        self.all_revision = self.all_revision.saturating_add(1);
        self.entries.clear();
        self.evicted_through = self.generation;
    }

    fn changed_keys_since(
        &self,
        since: RecoveryStatusMark,
    ) -> (RecoveryStatusMark, Option<Vec<K>>) {
        let current = self.mark();
        if since.all_revision != self.all_revision
            || since.generation > self.generation
            || since.generation < self.evicted_through
        {
            return (current, None);
        }
        if since.generation == self.generation {
            return (current, Some(Vec::new()));
        }
        let keys: BTreeSet<K> = self
            .entries
            .iter()
            .filter(|(generation, _)| *generation > since.generation)
            .map(|(_, key)| key.clone())
            .collect();
        (current, Some(keys.into_iter().collect()))
    }
}

type ObservedCapUnit = (TransportReconciliationRoute, String);

/// Process-local invalidation counters for tables feeding `Admission::live_fences()`,
/// route-scoped `catching_up` status checks, staged-route summaries, and
/// relay-scoped health/cooldown tracking.
/// `revision` advances on every trigger firing; `non_uncover_revision` advances
/// on every trigger firing outside a route-local `uncover_on_route_tx` call
/// whose affected route is durably recorded in `account_recovery_coverage_uncovers`.
#[derive(Default)]
pub(crate) struct RecoveryFenceCounters {
    pub(crate) revision: AtomicU64,
    pub(crate) non_uncover_revision: AtomicU64,
    pub(crate) released_delete_revision: AtomicU64,
    observed_cap_log: Mutex<RouteChangeLog<ObservedCapUnit>>,
    status_log: Mutex<RouteChangeLog<TransportReconciliationRoute>>,
    staged_log: Mutex<RouteChangeLog<TransportReconciliationRoute>>,
    relay_health_log: Mutex<RouteChangeLog<String>>,
}

impl RecoveryFenceCounters {
    pub(crate) fn status_mark(&self) -> RecoveryStatusMark {
        self.status_log
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .mark()
    }

    pub(crate) fn status_changed_routes_since(
        &self,
        since: RecoveryStatusMark,
    ) -> (
        RecoveryStatusMark,
        Option<Vec<TransportReconciliationRoute>>,
    ) {
        self.status_log
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .changed_keys_since(since)
    }

    pub(crate) fn staged_mark(&self) -> RecoveryStatusMark {
        self.staged_log
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .mark()
    }

    pub(crate) fn staged_changed_routes_since(
        &self,
        since: RecoveryStatusMark,
    ) -> (
        RecoveryStatusMark,
        Option<Vec<TransportReconciliationRoute>>,
    ) {
        self.staged_log
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .changed_keys_since(since)
    }

    pub(crate) fn relay_health_mark(&self) -> RecoveryStatusMark {
        self.relay_health_log
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .mark()
    }

    pub(crate) fn relay_health_changed_relays_since(
        &self,
        since: RecoveryStatusMark,
    ) -> (RecoveryStatusMark, Option<Vec<String>>) {
        self.relay_health_log
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .changed_keys_since(since)
    }

    pub(crate) fn observed_cap_mark(&self) -> RecoveryStatusMark {
        self.observed_cap_log
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .mark()
    }

    pub(crate) fn observed_cap_changed_units_since(
        &self,
        since: RecoveryStatusMark,
    ) -> (RecoveryStatusMark, Option<Vec<ObservedCapUnit>>) {
        self.observed_cap_log
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .changed_keys_since(since)
    }

    fn apply_pending(&self, pending: PendingRecoveryEntries) {
        if !pending.status.is_empty() {
            let mut log = self
                .status_log
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            for route in pending.status {
                match route {
                    Some(route) => log.record_key(route),
                    None => log.record_all(),
                }
            }
        }
        if !pending.staged.is_empty() {
            let mut log = self
                .staged_log
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            for route in pending.staged {
                match route {
                    Some(route) => log.record_key(route),
                    None => log.record_all(),
                }
            }
        }
        if !pending.relay_health.is_empty() {
            let mut log = self
                .relay_health_log
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            for relay in pending.relay_health {
                match relay {
                    Some(relay) => log.record_key(relay),
                    None => log.record_all(),
                }
            }
        }
        if !pending.observed_cap.is_empty() {
            let mut log = self
                .observed_cap_log
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            for unit in pending.observed_cap {
                match unit {
                    Some(unit) => log.record_key(unit),
                    None => log.record_all(),
                }
            }
        }
        if pending.released_deletes > 0 {
            self.released_delete_revision
                .fetch_add(pending.released_deletes, Ordering::Release);
        }
        if pending.non_uncover_fence_changes > 0 {
            self.non_uncover_revision
                .fetch_add(pending.non_uncover_fence_changes, Ordering::Release);
        }
        if pending.fence_changes > 0 {
            self.revision
                .fetch_add(pending.fence_changes, Ordering::Release);
        }
    }

    fn invalidate_all(&self) {
        self.status_log
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .record_all();
        self.staged_log
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .record_all();
        self.relay_health_log
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .record_all();
        self.observed_cap_log
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .record_all();
        self.released_delete_revision
            .fetch_add(1, Ordering::Release);
        self.non_uncover_revision.fetch_add(1, Ordering::Release);
        self.revision.fetch_add(1, Ordering::Release);
    }
}

#[derive(Default)]
struct PendingRecoveryEntries {
    fence_changes: u64,
    non_uncover_fence_changes: u64,
    released_deletes: u64,
    status: Vec<Option<TransportReconciliationRoute>>,
    staged: Vec<Option<TransportReconciliationRoute>>,
    relay_health: Vec<Option<String>>,
    observed_cap: Vec<Option<ObservedCapUnit>>,
}

impl PendingRecoveryEntries {
    fn is_empty(&self) -> bool {
        self.fence_changes == 0
            && self.non_uncover_fence_changes == 0
            && self.released_deletes == 0
            && self.status.is_empty()
            && self.staged.is_empty()
            && self.relay_health.is_empty()
            && self.observed_cap.is_empty()
    }

    fn extend(&mut self, mut other: Self) {
        self.fence_changes = self.fence_changes.saturating_add(other.fence_changes);
        self.non_uncover_fence_changes = self
            .non_uncover_fence_changes
            .saturating_add(other.non_uncover_fence_changes);
        self.released_deletes = self.released_deletes.saturating_add(other.released_deletes);
        self.status.append(&mut other.status);
        self.staged.append(&mut other.staged);
        self.relay_health.append(&mut other.relay_health);
        self.observed_cap.append(&mut other.observed_cap);
    }
}

#[derive(Default)]
struct PendingRecoveryState {
    uncommitted: PendingRecoveryEntries,
    committed: PendingRecoveryEntries,
}

/// Per-connection app-side recovery caches owned by the opened account handle
/// and shared with every [`SqliteAppStorage`] derived from it.
#[derive(Default)]
pub(crate) struct AppRecoveryCaches {
    pub(crate) staged_summary: Mutex<Option<crate::app::recovery_staging::StagedSummaryCache>>,
    pub(crate) observed_caps: Mutex<Option<crate::app::recovery_units::ObservedCapsCache>>,
}

/// Per-connection buffer for recovery-ledger trigger invalidations.
///
/// Triggers append to `uncommitted` while statements run; SQLite's commit hook
/// promotes `uncommitted` to `committed`, its rollback hook discards
/// `uncommitted`, and the connection guard's release hook publishes into the
/// shared [`RecoveryFenceCounters`] only once `conn.is_autocommit()` is true
/// (after `COMMIT` has completed). Sibling handles therefore never consume a
/// bumped watermark while still reading old committed rows.
pub(crate) struct RecoveryInvalidationBuffer {
    shared: Arc<RecoveryFenceCounters>,
    own_non_uncover_revision: AtomicU64,
    state: Mutex<PendingRecoveryState>,
}

impl RecoveryInvalidationBuffer {
    fn new(shared: Arc<RecoveryFenceCounters>) -> Self {
        Self {
            shared,
            own_non_uncover_revision: AtomicU64::new(0),
            state: Mutex::new(PendingRecoveryState::default()),
        }
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, PendingRecoveryState> {
        self.state.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn record_fence_change(&self, route_local_uncover: bool) {
        let mut state = self.lock_state();
        state.uncommitted.fence_changes = state.uncommitted.fence_changes.saturating_add(1);
        if !route_local_uncover {
            state.uncommitted.non_uncover_fence_changes = state
                .uncommitted
                .non_uncover_fence_changes
                .saturating_add(1);
        }
    }

    fn record_released_delete(&self) {
        let mut state = self.lock_state();
        state.uncommitted.released_deletes = state.uncommitted.released_deletes.saturating_add(1);
    }

    fn record_status_change(&self, route: Option<TransportReconciliationRoute>) {
        self.lock_state().uncommitted.status.push(route);
    }

    fn record_staged_change(&self, route: Option<TransportReconciliationRoute>) {
        self.lock_state().uncommitted.staged.push(route);
    }

    fn record_relay_health_change(&self, relay: Option<String>) {
        self.lock_state().uncommitted.relay_health.push(relay);
    }

    fn record_observed_cap_change(&self, unit: Option<ObservedCapUnit>) {
        self.lock_state().uncommitted.observed_cap.push(unit);
    }

    pub(crate) fn note_commit(&self) {
        let mut state = self.lock_state();
        if !state.uncommitted.is_empty() {
            let promoted = std::mem::take(&mut state.uncommitted);
            state.committed.extend(promoted);
        }
    }

    pub(crate) fn discard_uncommitted(&self) {
        self.lock_state().uncommitted = PendingRecoveryEntries::default();
    }

    pub(crate) fn flush_if_autocommit(&self, conn: &Connection) {
        if !conn.is_autocommit() {
            return;
        }
        let taken = {
            let mut state = self.lock_state();
            if state.committed.is_empty() && state.uncommitted.is_empty() {
                return;
            }
            let mut taken = std::mem::take(&mut state.committed);
            taken.extend(std::mem::take(&mut state.uncommitted));
            taken
        };
        if taken.non_uncover_fence_changes > 0 {
            self.own_non_uncover_revision
                .fetch_add(taken.non_uncover_fence_changes, Ordering::Release);
        }
        self.shared.apply_pending(taken);
    }

    pub(crate) fn own_non_uncover_revision(&self) -> u64 {
        self.own_non_uncover_revision.load(Ordering::Acquire)
    }

    pub(crate) fn uncommitted_non_uncover_fence_changes(&self) -> u64 {
        self.lock_state().uncommitted.non_uncover_fence_changes
    }

    pub(crate) fn invalidate_all(&self) {
        self.shared.invalidate_all();
    }

    pub(crate) fn pending_staged_routes(&self) -> Option<Vec<TransportReconciliationRoute>> {
        let state = self.lock_state();
        let mut routes = Vec::new();
        for entry in state
            .committed
            .staged
            .iter()
            .chain(state.uncommitted.staged.iter())
        {
            routes.push(entry.as_ref()?.clone());
        }
        Some(routes)
    }

    pub(crate) fn pending_observed_cap_units(&self) -> Option<Vec<ObservedCapUnit>> {
        let state = self.lock_state();
        let mut units = Vec::new();
        for entry in state
            .committed
            .observed_cap
            .iter()
            .chain(state.uncommitted.observed_cap.iter())
        {
            units.push(entry.as_ref()?.clone());
        }
        Some(units)
    }
}

thread_local! {
    static ROUTE_LOCAL_UNCOVER_DEPTH: Cell<usize> = const { Cell::new(0) };
}

pub(crate) struct RouteLocalUncoverGuard;

impl Drop for RouteLocalUncoverGuard {
    fn drop(&mut self) {
        ROUTE_LOCAL_UNCOVER_DEPTH.with(|depth| depth.set(depth.get().saturating_sub(1)));
    }
}

/// Mark the current thread as executing a route-local uncover whose affected
/// route is logged in `account_recovery_coverage_uncovers`.
pub(crate) fn enter_route_local_uncover() -> RouteLocalUncoverGuard {
    ROUTE_LOCAL_UNCOVER_DEPTH.with(|depth| depth.set(depth.get().saturating_add(1)));
    RouteLocalUncoverGuard
}

static NOTIFICATION_REVISIONS: LazyLock<Mutex<HashMap<PathBuf, Weak<AtomicU64>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static RECOVERY_FENCE_REVISIONS: LazyLock<Mutex<HashMap<PathBuf, Weak<RecoveryFenceCounters>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// The canonical path of `conn`'s main database, which every connection to
/// that file in this process shares; `None` for an in-memory database.
pub(crate) fn database_file(conn: &Connection) -> StorageResult<Option<PathBuf>> {
    let path = match conn.path() {
        Some(path) => Cow::Borrowed(Path::new(path)),
        None => {
            // path() rejects non-UTF-8 Unix filenames; SQLite retains their bytes.
            let filename: Vec<u8> = conn
                .query_row(
                    "SELECT CAST(file AS BLOB) FROM pragma_database_list WHERE name = 'main'",
                    [],
                    |row| row.get(0),
                )
                .storage()?;
            #[cfg(unix)]
            let path = {
                use std::os::unix::ffi::OsStringExt;
                PathBuf::from(std::ffi::OsString::from_vec(filename))
            };
            #[cfg(not(unix))]
            let path = PathBuf::from(
                String::from_utf8(filename)
                    .map_err(|_| StorageError::Backend("invalid database filename".into()))?,
            );
            Cow::Owned(path)
        }
    };
    if path.as_os_str().is_empty() {
        return Ok(None);
    }
    path.canonicalize()
        .map(Some)
        .map_err(|error| StorageError::Backend(format!("database identity: {error}")))
}

fn database_revision<T: Default>(
    revisions: &Mutex<HashMap<PathBuf, Weak<T>>>,
    conn: &Connection,
) -> StorageResult<Arc<T>> {
    let Some(path) = database_file(conn)? else {
        return Ok(Arc::new(T::default()));
    };
    let mut revisions = revisions.lock().unwrap_or_else(|error| error.into_inner());
    revisions.retain(|_, revision| revision.strong_count() > 0);
    if let Some(revision) = revisions.get(&path).and_then(Weak::upgrade) {
        return Ok(revision);
    }
    let revision = Arc::new(T::default());
    revisions.insert(path, Arc::downgrade(&revision));
    Ok(revision)
}

pub(crate) fn notification_counter(conn: &Connection) -> StorageResult<Arc<AtomicU64>> {
    let revision = database_revision(&NOTIFICATION_REVISIONS, conn)?;
    let counter = revision.clone();
    conn.create_scalar_function(
        "marmot_notification_changed",
        0,
        FunctionFlags::SQLITE_UTF8,
        move |_| {
            counter.fetch_add(1, Ordering::Release);
            Ok(0i64)
        },
    )
    .storage()?;
    conn.execute_batch(
        "CREATE TEMP TRIGGER notification_group_insert AFTER INSERT ON main.account_groups
         BEGIN SELECT marmot_notification_changed(); END;
         CREATE TEMP TRIGGER notification_group_update AFTER UPDATE ON main.account_groups
         BEGIN SELECT marmot_notification_changed(); END;
         CREATE TEMP TRIGGER notification_group_delete AFTER DELETE ON main.account_groups
         BEGIN SELECT marmot_notification_changed(); END;
         CREATE TEMP TRIGGER notification_policy_insert AFTER INSERT ON main.notification_settings
         BEGIN SELECT marmot_notification_changed(); END;
         CREATE TEMP TRIGGER notification_policy_update AFTER UPDATE ON main.notification_settings
         WHEN OLD.account_label IS NOT NEW.account_label
           OR OLD.account_id_hex IS NOT NEW.account_id_hex
           OR OLD.local_notifications_enabled IS NOT NEW.local_notifications_enabled
           OR OLD.native_push_enabled IS NOT NEW.native_push_enabled
         BEGIN SELECT marmot_notification_changed(); END;
         CREATE TEMP TRIGGER notification_policy_delete AFTER DELETE ON main.notification_settings
         BEGIN SELECT marmot_notification_changed(); END;
         CREATE TEMP TRIGGER notification_mute_insert AFTER INSERT ON main.chat_notification_settings
         BEGIN SELECT marmot_notification_changed(); END;
         CREATE TEMP TRIGGER notification_mute_update AFTER UPDATE ON main.chat_notification_settings
         WHEN OLD.group_id_hex IS NOT NEW.group_id_hex
           OR OLD.muted_until_ms IS NOT NEW.muted_until_ms
         BEGIN SELECT marmot_notification_changed(); END;
         CREATE TEMP TRIGGER notification_mute_delete AFTER DELETE ON main.chat_notification_settings
         BEGIN SELECT marmot_notification_changed(); END;
         CREATE TEMP TRIGGER notification_mode_insert AFTER INSERT ON main.chat_notification_modes
         BEGIN SELECT marmot_notification_changed(); END;
         CREATE TEMP TRIGGER notification_mode_update AFTER UPDATE ON main.chat_notification_modes
         WHEN OLD.group_id_hex IS NOT NEW.group_id_hex
           OR OLD.mode IS NOT NEW.mode
         BEGIN SELECT marmot_notification_changed(); END;
         CREATE TEMP TRIGGER notification_mode_delete AFTER DELETE ON main.chat_notification_modes
         BEGIN SELECT marmot_notification_changed(); END;
         CREATE TEMP TRIGGER notification_lineage_insert AFTER INSERT ON main.app_group_reinit_continuity
         BEGIN SELECT marmot_notification_changed(); END;
         CREATE TEMP TRIGGER notification_lineage_update AFTER UPDATE ON main.app_group_reinit_continuity
         WHEN OLD.predecessor_group_id_hex IS NOT NEW.predecessor_group_id_hex
           OR OLD.successor_group_id_hex IS NOT NEW.successor_group_id_hex
         BEGIN SELECT marmot_notification_changed(); END;
         CREATE TEMP TRIGGER notification_lineage_delete AFTER DELETE ON main.app_group_reinit_continuity
         BEGIN SELECT marmot_notification_changed(); END;",
    ).storage()?;
    Ok(revision)
}

/// Process-local invalidation token for every SQLite table that feeds
/// `Admission::live_fences()` (mdk#4446). Ignores attempt-timestamp, slicing,
/// and relay-caps metadata writes that cannot alter live-frame fences, while
/// buffering every fence, goal, coverage, span, staging, epoch-gap, unit
/// retry/saturation, and relay health/cooldown change per connection and
/// publishing it post-commit (discarding uncommitted entries on rollback).
pub(crate) fn recovery_fence_counter(
    conn: &Connection,
) -> StorageResult<(Arc<RecoveryFenceCounters>, Arc<RecoveryInvalidationBuffer>)> {
    let counters = database_revision(&RECOVERY_FENCE_REVISIONS, conn)?;
    let buffer = Arc::new(RecoveryInvalidationBuffer::new(counters.clone()));
    let fence_buf = buffer.clone();
    conn.create_scalar_function(
        "marmot_recovery_fence_changed",
        0,
        FunctionFlags::SQLITE_UTF8,
        move |_| {
            let route_local_uncover = ROUTE_LOCAL_UNCOVER_DEPTH.with(|depth| depth.get() > 0);
            fence_buf.record_fence_change(route_local_uncover);
            Ok(0i64)
        },
    )
    .storage()?;
    let released_buf = buffer.clone();
    conn.create_scalar_function(
        "marmot_recovery_released_deleted",
        0,
        FunctionFlags::SQLITE_UTF8,
        move |_| {
            released_buf.record_released_delete();
            Ok(0i64)
        },
    )
    .storage()?;
    let status_buf = buffer.clone();
    conn.create_scalar_function(
        "marmot_recovery_status_changed",
        2,
        FunctionFlags::SQLITE_UTF8,
        move |ctx| {
            let route = match (ctx.get_raw(0), ctx.get_raw(1)) {
                (ValueRef::Null, ValueRef::Null) => None,
                (ValueRef::Integer(kind), ValueRef::Blob(id)) => {
                    crate::app::recovery_coverage::route_from(kind, id).ok()
                }
                _ => None,
            };
            status_buf.record_status_change(route);
            Ok(0i64)
        },
    )
    .storage()?;
    let staged_buf = buffer.clone();
    conn.create_scalar_function(
        "marmot_recovery_staged_changed",
        2,
        FunctionFlags::SQLITE_UTF8,
        move |ctx| {
            let route = match (ctx.get_raw(0), ctx.get_raw(1)) {
                (ValueRef::Null, ValueRef::Null) => None,
                (ValueRef::Integer(kind), ValueRef::Blob(id)) => {
                    crate::app::recovery_coverage::route_from(kind, id).ok()
                }
                _ => None,
            };
            staged_buf.record_staged_change(route);
            Ok(0i64)
        },
    )
    .storage()?;
    let relay_buf = buffer.clone();
    conn.create_scalar_function(
        "marmot_recovery_relay_health_changed",
        1,
        FunctionFlags::SQLITE_UTF8,
        move |ctx| {
            let relay = match ctx.get_raw(0) {
                ValueRef::Text(bytes) => std::str::from_utf8(bytes).ok().map(str::to_owned),
                _ => None,
            };
            relay_buf.record_relay_health_change(relay);
            Ok(0i64)
        },
    )
    .storage()?;
    let observed_cap_buf = buffer.clone();
    conn.create_scalar_function(
        "marmot_recovery_observed_cap_changed",
        3,
        FunctionFlags::SQLITE_UTF8,
        move |ctx| {
            let unit = match (ctx.get_raw(0), ctx.get_raw(1), ctx.get_raw(2)) {
                (ValueRef::Integer(kind), ValueRef::Blob(id), ValueRef::Text(relay)) => {
                    match (
                        crate::app::recovery_coverage::route_from(kind, id),
                        std::str::from_utf8(relay),
                    ) {
                        (Ok(route), Ok(relay)) => Some((route, relay.to_owned())),
                        _ => None,
                    }
                }
                _ => None,
            };
            observed_cap_buf.record_observed_cap_change(unit);
            Ok(0i64)
        },
    )
    .storage()?;
    conn.execute_batch(
        "CREATE TEMP TRIGGER recovery_fence_unit_fences_ins AFTER INSERT ON main.account_recovery_unit_fences
         BEGIN SELECT marmot_recovery_fence_changed(); END;
         CREATE TEMP TRIGGER recovery_fence_unit_fences_upd AFTER UPDATE ON main.account_recovery_unit_fences
         BEGIN SELECT marmot_recovery_fence_changed(); END;
         CREATE TEMP TRIGGER recovery_fence_unit_fences_del AFTER DELETE ON main.account_recovery_unit_fences
         BEGIN SELECT marmot_recovery_fence_changed(); END;
         CREATE TEMP TRIGGER recovery_fence_goals_ins AFTER INSERT ON main.account_recovery_coverage_goals
         BEGIN SELECT marmot_recovery_fence_changed(), marmot_recovery_status_changed(NEW.route_kind, NEW.route_id); END;
         CREATE TEMP TRIGGER recovery_fence_goals_upd AFTER UPDATE ON main.account_recovery_coverage_goals
         WHEN OLD.since_seconds IS NOT NEW.since_seconds
           OR OLD.settled_below_seconds IS NOT NEW.settled_below_seconds
           OR OLD.route_kind IS NOT NEW.route_kind
           OR OLD.route_id IS NOT NEW.route_id
         BEGIN SELECT marmot_recovery_fence_changed(), marmot_recovery_status_changed(OLD.route_kind, OLD.route_id), marmot_recovery_status_changed(NEW.route_kind, NEW.route_id); END;
         CREATE TEMP TRIGGER recovery_fence_goals_del AFTER DELETE ON main.account_recovery_coverage_goals
         BEGIN SELECT marmot_recovery_fence_changed(), marmot_recovery_status_changed(OLD.route_kind, OLD.route_id); END;
         CREATE TEMP TRIGGER recovery_fence_coverage_ins AFTER INSERT ON main.account_recovery_coverage
         BEGIN SELECT marmot_recovery_fence_changed(), marmot_recovery_status_changed(NEW.route_kind, NEW.route_id); END;
         CREATE TEMP TRIGGER recovery_fence_coverage_upd AFTER UPDATE ON main.account_recovery_coverage
         BEGIN SELECT marmot_recovery_fence_changed(), marmot_recovery_status_changed(OLD.route_kind, OLD.route_id), marmot_recovery_status_changed(NEW.route_kind, NEW.route_id); END;
         CREATE TEMP TRIGGER recovery_fence_coverage_del AFTER DELETE ON main.account_recovery_coverage
         BEGIN SELECT marmot_recovery_fence_changed(), marmot_recovery_status_changed(OLD.route_kind, OLD.route_id); END;
         CREATE TEMP TRIGGER recovery_fence_spans_ins AFTER INSERT ON main.account_recovery_unit_spans
         BEGIN SELECT marmot_recovery_fence_changed(), marmot_recovery_status_changed(NEW.route_kind, NEW.route_id); END;
         CREATE TEMP TRIGGER recovery_fence_spans_upd AFTER UPDATE ON main.account_recovery_unit_spans
         BEGIN SELECT marmot_recovery_fence_changed(), marmot_recovery_status_changed(OLD.route_kind, OLD.route_id), marmot_recovery_status_changed(NEW.route_kind, NEW.route_id); END;
         CREATE TEMP TRIGGER recovery_fence_spans_del AFTER DELETE ON main.account_recovery_unit_spans
         BEGIN SELECT marmot_recovery_fence_changed(), marmot_recovery_status_changed(OLD.route_kind, OLD.route_id); END;
         CREATE TEMP TRIGGER recovery_fence_staged_ins AFTER INSERT ON main.account_recovery_staged
         BEGIN SELECT marmot_recovery_fence_changed(), marmot_recovery_staged_changed(NEW.route_kind, NEW.route_id); END;
         CREATE TEMP TRIGGER recovery_fence_staged_upd AFTER UPDATE ON main.account_recovery_staged
         BEGIN SELECT marmot_recovery_fence_changed(), marmot_recovery_staged_changed(OLD.route_kind, OLD.route_id), marmot_recovery_staged_changed(NEW.route_kind, NEW.route_id); END;
         CREATE TEMP TRIGGER recovery_fence_staged_del AFTER DELETE ON main.account_recovery_staged
         BEGIN SELECT marmot_recovery_fence_changed(), marmot_recovery_staged_changed(OLD.route_kind, OLD.route_id); END;
         CREATE TEMP TRIGGER recovery_fence_epoch_gaps_ins AFTER INSERT ON main.account_recovery_epoch_gaps
         BEGIN SELECT marmot_recovery_fence_changed(), marmot_recovery_status_changed(NULL, NULL); END;
         CREATE TEMP TRIGGER recovery_fence_epoch_gaps_upd AFTER UPDATE ON main.account_recovery_epoch_gaps
         BEGIN SELECT marmot_recovery_fence_changed(), marmot_recovery_status_changed(NULL, NULL); END;
         CREATE TEMP TRIGGER recovery_fence_epoch_gaps_del AFTER DELETE ON main.account_recovery_epoch_gaps
         BEGIN SELECT marmot_recovery_fence_changed(), marmot_recovery_status_changed(NULL, NULL); END;
         CREATE TEMP TRIGGER recovery_fence_units_ins AFTER INSERT ON main.account_recovery_units
         WHEN NEW.state != 0 OR NEW.probe != 0 OR NEW.no_progress != 0 OR NEW.saturated_second IS NOT NULL
         BEGIN SELECT marmot_recovery_fence_changed(), marmot_recovery_status_changed(NEW.route_kind, NEW.route_id); END;
         CREATE TEMP TRIGGER recovery_fence_units_upd AFTER UPDATE ON main.account_recovery_units
         WHEN OLD.state IS NOT NEW.state
           OR OLD.probe IS NOT NEW.probe
           OR OLD.no_progress IS NOT NEW.no_progress
           OR OLD.saturated_second IS NOT NEW.saturated_second
           OR OLD.route_kind IS NOT NEW.route_kind
           OR OLD.route_id IS NOT NEW.route_id
         BEGIN SELECT marmot_recovery_fence_changed(), marmot_recovery_status_changed(OLD.route_kind, OLD.route_id), marmot_recovery_status_changed(NEW.route_kind, NEW.route_id); END;
         CREATE TEMP TRIGGER recovery_fence_units_del AFTER DELETE ON main.account_recovery_units
         BEGIN SELECT marmot_recovery_fence_changed(), marmot_recovery_status_changed(OLD.route_kind, OLD.route_id); END;
         CREATE TEMP TRIGGER recovery_observed_cap_ins AFTER INSERT ON main.account_recovery_units
         WHEN NEW.observed_cap IS NOT NULL
         BEGIN SELECT marmot_recovery_observed_cap_changed(NEW.route_kind, NEW.route_id, NEW.relay); END;
         CREATE TEMP TRIGGER recovery_observed_cap_upd AFTER UPDATE ON main.account_recovery_units
         WHEN OLD.observed_cap IS NOT NEW.observed_cap
           OR OLD.route_kind IS NOT NEW.route_kind
           OR OLD.route_id IS NOT NEW.route_id
           OR OLD.relay IS NOT NEW.relay
         BEGIN SELECT marmot_recovery_observed_cap_changed(OLD.route_kind, OLD.route_id, OLD.relay), marmot_recovery_observed_cap_changed(NEW.route_kind, NEW.route_id, NEW.relay); END;
         CREATE TEMP TRIGGER recovery_observed_cap_del AFTER DELETE ON main.account_recovery_units
         WHEN OLD.observed_cap IS NOT NULL
         BEGIN SELECT marmot_recovery_observed_cap_changed(OLD.route_kind, OLD.route_id, OLD.relay); END;
         CREATE TEMP TRIGGER recovery_fence_relays_ins AFTER INSERT ON main.account_recovery_relays
         WHEN NEW.unreachable_streak != 0 OR NEW.cooldown_until_seconds IS NOT NULL
         BEGIN SELECT marmot_recovery_fence_changed(), marmot_recovery_relay_health_changed(NEW.relay); END;
         CREATE TEMP TRIGGER recovery_fence_relays_upd AFTER UPDATE ON main.account_recovery_relays
         WHEN OLD.unreachable_streak IS NOT NEW.unreachable_streak
           OR OLD.cooldown_until_seconds IS NOT NEW.cooldown_until_seconds
         BEGIN SELECT marmot_recovery_fence_changed(); END;
         CREATE TEMP TRIGGER recovery_relay_health_upd AFTER UPDATE ON main.account_recovery_relays
         WHEN (OLD.unreachable_streak > 0) IS NOT (NEW.unreachable_streak > 0)
           OR OLD.cooldown_until_seconds IS NOT NEW.cooldown_until_seconds
           OR OLD.relay IS NOT NEW.relay
         BEGIN SELECT marmot_recovery_relay_health_changed(OLD.relay), marmot_recovery_relay_health_changed(NEW.relay); END;
         CREATE TEMP TRIGGER recovery_fence_relays_del AFTER DELETE ON main.account_recovery_relays
         BEGIN SELECT marmot_recovery_fence_changed(); END;
         CREATE TEMP TRIGGER recovery_relay_health_del AFTER DELETE ON main.account_recovery_relays
         WHEN OLD.unreachable_streak > 0 OR OLD.cooldown_until_seconds IS NOT NULL
         BEGIN SELECT marmot_recovery_relay_health_changed(OLD.relay); END;
         CREATE TEMP TRIGGER recovery_released_ins AFTER INSERT ON main.account_recovery_coverage_released
         BEGIN SELECT marmot_recovery_status_changed(NEW.route_kind, NEW.route_id); END;
         CREATE TEMP TRIGGER recovery_released_del AFTER DELETE ON main.account_recovery_coverage_released
         BEGIN SELECT marmot_recovery_released_deleted(), marmot_recovery_status_changed(OLD.route_kind, OLD.route_id); END;",
    )
    .storage()?;
    Ok((counters, buffer))
}

impl SqliteAccountStorage {
    /// The app side's handle on this account database, over the same
    /// connection: it opens nothing and closes with this storage.
    pub fn app_storage(&self) -> SqliteAppStorage {
        SqliteAppStorage {
            connection: self.connection.clone(),
            notification_revision: self.notification_revision.clone(),
            recovery_fence_counters: self.recovery_fence_counters.clone(),
            recovery_invalidations: self.recovery_invalidations.clone(),
            recovery_caches: self.app_recovery_caches.clone(),
            group_writes: self.group_writes.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        CopyFloorReason, RecoveryCoverageProof, RecoveryCoverageSlice, StoredEpochBackfillIntent,
    };

    #[test]
    fn recovery_status_log_tracks_route_scoped_writes_epoch_gaps_and_eviction() {
        let storage = SqliteAccountStorage::in_memory().unwrap();
        let app = storage.app_storage();
        let route_a = TransportReconciliationRoute::Group([0x11; 32]);
        let route_b = TransportReconciliationRoute::Group([0x22; 32]);
        let relay = "wss://relay.example/";

        let mark0 = app.recovery_status_mark();
        let (mark_idle, idle_routes) = app.recovery_status_changed_routes_since(mark0);
        assert_eq!(mark_idle, mark0);
        assert_eq!(idle_routes, Some(Vec::new()));

        // Route-local coverage/goal writes on `route_a` report only `route_a`.
        app.widen_recovery_coverage_goals(
            std::slice::from_ref(&route_a),
            100,
            CopyFloorReason::Clamp,
        )
        .unwrap();
        app.record_recovery_coverage(
            &[RecoveryCoverageSlice {
                route: &route_a,
                relay,
                since_seconds: 100,
                until_seconds: 120,
                proof: RecoveryCoverageProof::SweepSlice,
            }],
            200,
        )
        .unwrap();
        let (mark1, changed1) = app.recovery_status_changed_routes_since(mark0);
        assert_eq!(changed1, Some(vec![route_a.clone()]));
        assert_eq!(
            app.recovery_status_changed_routes_since(mark1).1,
            Some(Vec::new())
        );

        // Repeated consecutive writes on the same route coalesce without
        // overflowing the bounded log.
        for second in 201..(201 + STATUS_ROUTE_LOG_CAP as u64 + 64) {
            app.record_recovery_coverage(
                &[RecoveryCoverageSlice {
                    route: &route_a,
                    relay,
                    since_seconds: second,
                    until_seconds: second,
                    proof: RecoveryCoverageProof::SweepSlice,
                }],
                second,
            )
            .unwrap();
        }
        let (mark2, changed2) = app.recovery_status_changed_routes_since(mark1);
        assert_eq!(changed2, Some(vec![route_a.clone()]));

        // Non-status fence writes (`account_recovery_unit_fences`) do NOT
        // trigger status invalidation.
        app.set_recovery_unit_fences(
            &route_b,
            relay,
            &[crate::RecoveryCoverageRange {
                since_seconds: 100,
                until_seconds: 120,
            }],
        )
        .unwrap();
        let (mark_after_fence, changed_after_fence) =
            app.recovery_status_changed_routes_since(mark2);
        assert_eq!(mark_after_fence, mark2);
        assert_eq!(changed_after_fence, Some(Vec::new()));

        // Epoch-gap writes invalidate account-wide (`None`), and subsequent
        // marks track route-local writes again.
        app.arm_epoch_backfill_intents(&[StoredEpochBackfillIntent {
            group_id_hex: hex::encode([0x33u8; 32]),
            stalled_epoch: 7,
        }])
        .unwrap();
        let (mark3, changed3) = app.recovery_status_changed_routes_since(mark2);
        assert_eq!(changed3, None);
        assert_eq!(
            app.recovery_status_changed_routes_since(mark3).1,
            Some(Vec::new())
        );

        app.widen_recovery_coverage_goals(
            std::slice::from_ref(&route_b),
            100,
            CopyFloorReason::Clamp,
        )
        .unwrap();
        let (mark4, changed4) = app.recovery_status_changed_routes_since(mark3);
        assert_eq!(changed4, Some(vec![route_b.clone()]));

        // Exceeding STATUS_ROUTE_LOG_CAP distinct routes evicts earlier marks
        // conservatively (`None`), while post-eviction marks still stay exact.
        let mut distinct_routes = Vec::with_capacity(STATUS_ROUTE_LOG_CAP + 2);
        for idx in 0..(STATUS_ROUTE_LOG_CAP + 2) {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(idx as u64).to_be_bytes());
            id[31] = 0xfe;
            distinct_routes.push(TransportReconciliationRoute::Group(id));
        }
        app.widen_recovery_coverage_goals(&distinct_routes, 100, CopyFloorReason::Clamp)
            .unwrap();
        let (mark5, changed5) = app.recovery_status_changed_routes_since(mark4);
        assert_eq!(changed5, None);

        app.widen_recovery_coverage_goals(
            std::slice::from_ref(&TransportReconciliationRoute::Inbox),
            100,
            CopyFloorReason::Clamp,
        )
        .unwrap();
        let (mark6, changed6) = app.recovery_status_changed_routes_since(mark5);
        assert_eq!(changed6, Some(vec![TransportReconciliationRoute::Inbox]));

        // Inserting and deleting released-receipt markers record route-scoped
        // status changes even when no coverage/goal rows are touched.
        let (kind_a, id_a) = route_a.storage_key();
        app.lock()
            .unwrap()
            .execute(
                "INSERT INTO account_recovery_coverage_released (route_kind, route_id, second) VALUES (?1, ?2, 500)",
                rusqlite::params![kind_a, id_a],
            )
            .unwrap();
        let (mark7, changed7) = app.recovery_status_changed_routes_since(mark6);
        assert_eq!(changed7, Some(vec![route_a.clone()]));
        app.lock()
            .unwrap()
            .execute(
                "DELETE FROM account_recovery_coverage_released WHERE route_kind = ?1 AND route_id = ?2",
                rusqlite::params![kind_a, id_a],
            )
            .unwrap();
        let (_, changed8) = app.recovery_status_changed_routes_since(mark7);
        assert_eq!(changed8, Some(vec![route_a.clone()]));

        // Relay-health log tracks frontier-relevant changes per relay and
        // ignores repeated unreachable increments when cooldown is unchanged.
        let relay_a = "wss://relay-a.example/";
        let relay_b = "wss://relay-b.example/";
        let rmark0 = app.recovery_relay_health_mark();
        app.lock()
            .unwrap()
            .execute(
                "INSERT INTO account_recovery_relays (relay, unreachable_streak) VALUES (?1, 1)",
                [relay_a],
            )
            .unwrap();
        let (rmark1, rchanged1) = app.recovery_relay_health_changed_relays_since(rmark0);
        assert_eq!(rchanged1, Some(vec![relay_a.to_owned()]));
        // Incrementing unreachable_streak 1 -> 2 without changing cooldown
        // leaves frontier eligibility unchanged, so relay_health_log stays quiet.
        app.lock()
            .unwrap()
            .execute(
                "UPDATE account_recovery_relays SET unreachable_streak = 2 WHERE relay = ?1",
                [relay_a],
            )
            .unwrap();
        let (rmark2, rchanged2) = app.recovery_relay_health_changed_relays_since(rmark1);
        assert_eq!(rmark2, rmark1);
        assert_eq!(rchanged2, Some(Vec::new()));
        // Changing relay_b's cooldown records only relay_b.
        app.lock()
            .unwrap()
            .execute(
                "INSERT INTO account_recovery_relays (relay, unreachable_streak, cooldown_since_seconds, cooldown_until_seconds) VALUES (?1, 1, 1000, 1060)",
                [relay_b],
            )
            .unwrap();
        let (_, rchanged3) = app.recovery_relay_health_changed_relays_since(rmark2);
        assert_eq!(rchanged3, Some(vec![relay_b.to_owned()]));
    }

    #[test]
    fn recovery_invalidation_logs_publish_after_commit_across_sibling_handles() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("post-commit-logs.sqlite");
        let key = crate::SqlCipherKey::raw([0x51u8; 32]);
        let reader_storage = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        let writer_storage = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        let reader = reader_storage.app_storage();
        let writer = writer_storage.app_storage();

        let route_a = TransportReconciliationRoute::Group([0xaa; 32]);
        let route_b = TransportReconciliationRoute::Group([0xbb; 32]);
        let relay = "wss://sibling-commit.example/";
        let query_a = [(&route_a, relay)];

        // Warm reader's marks, revisions, and observed-cap cache.
        let status_mark0 = reader.recovery_status_mark();
        let staged_mark0 = reader.recovery_staged_mark();
        let relay_mark0 = reader.recovery_relay_health_mark();
        let fence_rev0 = reader.recovery_fence_revision();
        assert!(
            reader
                .recovery_relay_observed_caps(&query_a)
                .unwrap()
                .is_empty()
        );
        assert!(
            reader
                .recovery_unit_debts(&[(&route_a, relay, 200)])
                .unwrap()[0]
                .0
                .is_empty()
        );

        // Writer opens a transaction and mutates status, staged, relay health,
        // and observed_cap, then holds the transaction open while the sibling
        // reader refreshes.
        writer
            .with_transaction::<(), StorageError, _>(|| {
                writer.widen_recovery_coverage_goals(
                    std::slice::from_ref(&route_a),
                    100,
                    CopyFloorReason::Clamp,
                )?;
                writer.record_recovery_unit_slicing(&route_a, relay, 60, Some(33))?;
                {
                    let conn = writer.lock()?;
                    let (kind_a, id_a) = route_a.storage_key();
                    conn.execute(
                        "INSERT INTO account_recovery_staged
                         (event_id, route_kind, route_id, relay, created_at_seconds, payload,
                          metadata, format, bytes, staged_at_seconds)
                         VALUES (?1, ?2, ?3, ?4, 150, X'01', X'02', 1, 16, 200)",
                        rusqlite::params![&[0x10u8; 32][..], kind_a, id_a, relay],
                    )
                    .storage()?;
                    conn.execute(
                        "INSERT INTO account_recovery_relays
                         (relay, unreachable_streak, cooldown_since_seconds, cooldown_until_seconds)
                         VALUES (?1, 1, 200, 260)",
                        [relay],
                    )
                    .storage()?;
                }

                // Sibling reader refreshes mid-transaction: it still sees old
                // committed rows AND must NOT observe premature watermark bumps.
                assert_eq!(
                    reader.recovery_status_changed_routes_since(status_mark0),
                    (status_mark0, Some(Vec::new())),
                    "uncommitted write must not advance status_log on sibling handle"
                );
                assert_eq!(
                    reader.recovery_staged_changed_routes_since(staged_mark0),
                    (staged_mark0, Some(Vec::new())),
                    "uncommitted write must not advance staged_log on sibling handle"
                );
                assert_eq!(
                    reader.recovery_relay_health_changed_relays_since(relay_mark0),
                    (relay_mark0, Some(Vec::new())),
                    "uncommitted write must not advance relay_health_log on sibling handle"
                );
                assert_eq!(
                    reader.recovery_fence_revision(),
                    fence_rev0,
                    "uncommitted write must not advance fence revision on sibling handle"
                );
                assert!(
                    reader
                        .recovery_relay_observed_caps(&query_a)
                        .unwrap()
                        .is_empty(),
                    "sibling reader must still see committed observed_cap while writer tx is open"
                );
                assert!(
                    reader
                        .recovery_unit_debts(&[(&route_a, relay, 200)])
                        .unwrap()[0]
                        .0
                        .is_empty(),
                    "sibling reader must still see committed debt while writer tx is open"
                );
                Ok(())
            })
            .unwrap();

        // Once the writer commits, the sibling reader observes every watermark
        // advance and reads the committed rows.
        let (status_mark1, status_changed) =
            reader.recovery_status_changed_routes_since(status_mark0);
        assert_ne!(status_mark1, status_mark0);
        assert_eq!(status_changed, Some(vec![route_a.clone()]));
        let (staged_mark1, staged_changed) =
            reader.recovery_staged_changed_routes_since(staged_mark0);
        assert_ne!(staged_mark1, staged_mark0);
        assert_eq!(staged_changed, Some(vec![route_a.clone()]));
        let (relay_mark1, relay_changed) =
            reader.recovery_relay_health_changed_relays_since(relay_mark0);
        assert_ne!(relay_mark1, relay_mark0);
        assert_eq!(relay_changed, Some(vec![relay.to_owned()]));
        assert!(reader.recovery_fence_revision() > fence_rev0);
        assert_eq!(
            reader
                .recovery_relay_observed_caps(&query_a)
                .unwrap()
                .get(&(relay.to_owned(), false)),
            Some(&33)
        );
        assert!(
            !reader
                .recovery_unit_debts(&[(&route_a, relay, 200)])
                .unwrap()[0]
                .0
                .is_empty()
        );

        // A rolled-back write on the writer handle must discard its pending
        // entries and leave sibling watermarks untouched.
        let fence_rev1 = reader.recovery_fence_revision();
        let rolled_back: StorageResult<()> = writer.with_transaction(|| {
            writer.widen_recovery_coverage_goals(
                std::slice::from_ref(&route_b),
                100,
                CopyFloorReason::Clamp,
            )?;
            Err(StorageError::Backend("intentional rollback".into()))
        });
        assert!(rolled_back.is_err());
        assert_eq!(
            reader.recovery_status_changed_routes_since(status_mark1),
            (status_mark1, Some(Vec::new()))
        );
        assert_eq!(reader.recovery_fence_revision(), fence_rev1);

        writer_storage.close().unwrap();
        reader_storage.close().unwrap();
    }
}

//! The one place that turns the account handle into the app handle.

use crate::{SqliteAccountStorage, SqliteAppStorage, SqliteResultExt};
use cgka_traits::storage::{StorageError, StorageResult};
use rusqlite::{Connection, functions::FunctionFlags};
use std::borrow::Cow;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, LazyLock, Mutex, Weak,
    atomic::{AtomicU64, Ordering},
};

static NOTIFICATION_REVISIONS: LazyLock<Mutex<HashMap<PathBuf, Weak<AtomicU64>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static RECOVERY_FENCE_REVISIONS: LazyLock<Mutex<HashMap<PathBuf, Weak<AtomicU64>>>> =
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

fn database_revision(
    revisions: &Mutex<HashMap<PathBuf, Weak<AtomicU64>>>,
    conn: &Connection,
) -> StorageResult<Arc<AtomicU64>> {
    let Some(path) = database_file(conn)? else {
        return Ok(Arc::new(AtomicU64::new(0)));
    };
    let mut revisions = revisions.lock().unwrap_or_else(|error| error.into_inner());
    revisions.retain(|_, revision| revision.strong_count() > 0);
    if let Some(revision) = revisions.get(&path).and_then(Weak::upgrade) {
        return Ok(revision);
    }
    let revision = Arc::new(AtomicU64::new(0));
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
/// firing on every fence, goal, coverage, span, staging, epoch-gap, unit
/// retry/saturation, and relay health/cooldown change (including rollbacks).
pub(crate) fn recovery_fence_counter(conn: &Connection) -> StorageResult<Arc<AtomicU64>> {
    let revision = database_revision(&RECOVERY_FENCE_REVISIONS, conn)?;
    let counter = revision.clone();
    conn.create_scalar_function(
        "marmot_recovery_fence_changed",
        0,
        FunctionFlags::SQLITE_UTF8,
        move |_| {
            counter.fetch_add(1, Ordering::Release);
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
         BEGIN SELECT marmot_recovery_fence_changed(); END;
         CREATE TEMP TRIGGER recovery_fence_goals_upd AFTER UPDATE ON main.account_recovery_coverage_goals
         BEGIN SELECT marmot_recovery_fence_changed(); END;
         CREATE TEMP TRIGGER recovery_fence_goals_del AFTER DELETE ON main.account_recovery_coverage_goals
         BEGIN SELECT marmot_recovery_fence_changed(); END;
         CREATE TEMP TRIGGER recovery_fence_coverage_ins AFTER INSERT ON main.account_recovery_coverage
         BEGIN SELECT marmot_recovery_fence_changed(); END;
         CREATE TEMP TRIGGER recovery_fence_coverage_upd AFTER UPDATE ON main.account_recovery_coverage
         BEGIN SELECT marmot_recovery_fence_changed(); END;
         CREATE TEMP TRIGGER recovery_fence_coverage_del AFTER DELETE ON main.account_recovery_coverage
         BEGIN SELECT marmot_recovery_fence_changed(); END;
         CREATE TEMP TRIGGER recovery_fence_spans_ins AFTER INSERT ON main.account_recovery_unit_spans
         BEGIN SELECT marmot_recovery_fence_changed(); END;
         CREATE TEMP TRIGGER recovery_fence_spans_upd AFTER UPDATE ON main.account_recovery_unit_spans
         BEGIN SELECT marmot_recovery_fence_changed(); END;
         CREATE TEMP TRIGGER recovery_fence_spans_del AFTER DELETE ON main.account_recovery_unit_spans
         BEGIN SELECT marmot_recovery_fence_changed(); END;
         CREATE TEMP TRIGGER recovery_fence_staged_ins AFTER INSERT ON main.account_recovery_staged
         BEGIN SELECT marmot_recovery_fence_changed(); END;
         CREATE TEMP TRIGGER recovery_fence_staged_upd AFTER UPDATE ON main.account_recovery_staged
         BEGIN SELECT marmot_recovery_fence_changed(); END;
         CREATE TEMP TRIGGER recovery_fence_staged_del AFTER DELETE ON main.account_recovery_staged
         BEGIN SELECT marmot_recovery_fence_changed(); END;
         CREATE TEMP TRIGGER recovery_fence_epoch_gaps_ins AFTER INSERT ON main.account_recovery_epoch_gaps
         BEGIN SELECT marmot_recovery_fence_changed(); END;
         CREATE TEMP TRIGGER recovery_fence_epoch_gaps_upd AFTER UPDATE ON main.account_recovery_epoch_gaps
         BEGIN SELECT marmot_recovery_fence_changed(); END;
         CREATE TEMP TRIGGER recovery_fence_epoch_gaps_del AFTER DELETE ON main.account_recovery_epoch_gaps
         BEGIN SELECT marmot_recovery_fence_changed(); END;
         CREATE TEMP TRIGGER recovery_fence_units_ins AFTER INSERT ON main.account_recovery_units
         WHEN NEW.state != 0 OR NEW.probe != 0 OR NEW.no_progress != 0 OR NEW.saturated_second IS NOT NULL
         BEGIN SELECT marmot_recovery_fence_changed(); END;
         CREATE TEMP TRIGGER recovery_fence_units_upd AFTER UPDATE ON main.account_recovery_units
         WHEN OLD.state IS NOT NEW.state
           OR OLD.probe IS NOT NEW.probe
           OR OLD.no_progress IS NOT NEW.no_progress
           OR OLD.saturated_second IS NOT NEW.saturated_second
         BEGIN SELECT marmot_recovery_fence_changed(); END;
         CREATE TEMP TRIGGER recovery_fence_units_del AFTER DELETE ON main.account_recovery_units
         BEGIN SELECT marmot_recovery_fence_changed(); END;
         CREATE TEMP TRIGGER recovery_fence_relays_ins AFTER INSERT ON main.account_recovery_relays
         WHEN NEW.unreachable_streak != 0 OR NEW.cooldown_until_seconds IS NOT NULL
         BEGIN SELECT marmot_recovery_fence_changed(); END;
         CREATE TEMP TRIGGER recovery_fence_relays_upd AFTER UPDATE ON main.account_recovery_relays
         WHEN OLD.unreachable_streak IS NOT NEW.unreachable_streak
           OR OLD.cooldown_until_seconds IS NOT NEW.cooldown_until_seconds
         BEGIN SELECT marmot_recovery_fence_changed(); END;
         CREATE TEMP TRIGGER recovery_fence_relays_del AFTER DELETE ON main.account_recovery_relays
         BEGIN SELECT marmot_recovery_fence_changed(); END;",
    )
    .storage()?;
    Ok(revision)
}

impl SqliteAccountStorage {
    /// The app side's handle on this account database, over the same
    /// connection: it opens nothing and closes with this storage.
    pub fn app_storage(&self) -> SqliteAppStorage {
        SqliteAppStorage {
            connection: self.connection.clone(),
            notification_revision: self.notification_revision.clone(),
            recovery_fence_revision: self.recovery_fence_revision.clone(),
            group_writes: self.group_writes.clone(),
        }
    }
}

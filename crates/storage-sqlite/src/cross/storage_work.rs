//! Post-commit notifications for background storage work (mdk#2923, mdk#3265).
//!
//! Two classes of mutations can arrive from triggers or off-pass callers
//! without waking the account worker directly:
//! - inserts/updates on `attachment_worker_demand` (e.g., receiving a plain
//!   message with an attachment in an already-mirrored chat, or importing
//!   sibling history);
//! - deletes on `media_files` or `attachment_partial` (e.g.,
//!   `clear_avatar_cache`, clearing a file-backed draft, or partial-only
//!   scrubs).
//!
//! Both are tracked with connection-local `TEMP` counters (`media_cleanup_epoch`
//! for media deletions and `storage_work_demand_epoch` for attachment demand) so
//! SQLite rolls them back automatically on both full transaction rollbacks and
//! `ROLLBACK TO SAVEPOINT`. A lightweight atomic flag skips the `TEMP` query
//! completely on every statement release that touched neither table.

use crate::SqliteAccountStorage;
use crate::SqliteResultExt;
use crate::base::connection::CachedSql;
use cgka_traits::storage::StorageResult;
use rusqlite::Connection;
use rusqlite::functions::FunctionFlags;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

const TOUCHED_FUNCTION: &str = "mdk_storage_work_touched";

/// Committed storage-side mutations that require background worker work
/// without waiting for a periodic scan (mdk#2923, mdk#3265).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StorageWorkSignal {
    /// One or more `attachment_worker_demand` rows were inserted or updated.
    pub attachment_demand: bool,
    /// One or more `media_files` or `attachment_partial` rows were deleted.
    pub media_cleanup: bool,
}

impl StorageWorkSignal {
    /// Whether neither storage-work class changed in this commit.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        !self.attachment_demand && !self.media_cleanup
    }
}

/// Post-commit wakeup for background storage work; invoked only after a
/// transaction commits and with no SQLite connection or transaction lock held.
/// Must not panic.
pub type StorageWorkObserver = Arc<dyn Fn(StorageWorkSignal) + Send + Sync>;

#[derive(Default)]
struct StorageWorkState {
    last_cleanup: i64,
    last_demand: i64,
    observer: Option<StorageWorkObserver>,
}

/// Per-connection post-commit tracker for [`StorageWorkSignal`].
#[derive(Default)]
pub(crate) struct StorageWorkTracker {
    touched: AtomicBool,
    check_needed: AtomicBool,
    state: Mutex<StorageWorkState>,
}

impl StorageWorkTracker {
    pub(crate) fn set_observer(&self, observer: Option<StorageWorkObserver>) {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .observer = observer;
    }

    pub(crate) fn note_commit(&self) {
        if self.touched.swap(false, Ordering::AcqRel) {
            self.check_needed.store(true, Ordering::Release);
        }
    }

    pub(crate) fn note_rollback(&self) {
        self.touched.store(false, Ordering::Release);
    }

    /// Inspect the connection's `TEMP` counters once outside any transaction
    /// and return any committed [`StorageWorkSignal`] together with the
    /// installed observer.
    pub(crate) fn take_committed_signal(
        &self,
        conn: &Connection,
    ) -> Option<(StorageWorkObserver, StorageWorkSignal)> {
        if !conn.is_autocommit() || !self.check_needed.load(Ordering::Acquire) {
            return None;
        }
        let (cleanup, demand): (i64, i64) = conn
            .query_row_cached(
                "SELECT (SELECT deleted FROM temp.media_cleanup_epoch WHERE singleton = 1),
                        (SELECT demanded FROM temp.storage_work_demand_epoch WHERE singleton = 1)",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .ok()?;
        // Clear only after the counter read succeeds so a transient SQLite
        // failure (for example OOM) retries on the next guard release instead
        // of silently dropping the wake.
        self.check_needed.store(false, Ordering::Release);
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let signal = StorageWorkSignal {
            attachment_demand: demand > state.last_demand,
            media_cleanup: cleanup > state.last_cleanup,
        };
        state.last_demand = demand;
        state.last_cleanup = cleanup;
        if signal.is_empty() {
            return None;
        }
        state.observer.clone().map(|observer| (observer, signal))
    }
}

/// Register the scalar notification helper and `TEMP` triggers on `conn`.
/// Run once per opened connection, after migrations and
/// `create_media_cleanup_epoch`.
pub(crate) fn install(conn: &Connection) -> StorageResult<Arc<StorageWorkTracker>> {
    let tracker = Arc::new(StorageWorkTracker::default());
    let touched = Arc::clone(&tracker);
    conn.create_scalar_function(TOUCHED_FUNCTION, 0, FunctionFlags::SQLITE_UTF8, move |_| {
        touched.touched.store(true, Ordering::Release);
        Ok(0i64)
    })
    .storage()?;
    conn.execute_batch(
        "CREATE TEMP TABLE IF NOT EXISTS storage_work_demand_epoch (
             singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
             demanded INTEGER NOT NULL
         );
         INSERT OR IGNORE INTO temp.storage_work_demand_epoch (singleton, demanded) VALUES (1, 0);
         CREATE TEMP TRIGGER IF NOT EXISTS storage_work_attachment_demand_ins
         AFTER INSERT ON main.attachment_worker_demand
         BEGIN
             UPDATE temp.storage_work_demand_epoch
                SET demanded = demanded + 1
              WHERE singleton = 1;
             SELECT mdk_storage_work_touched();
         END;
         CREATE TEMP TRIGGER IF NOT EXISTS storage_work_attachment_demand_upd
         AFTER UPDATE ON main.attachment_worker_demand
         BEGIN
             UPDATE temp.storage_work_demand_epoch
                SET demanded = demanded + 1
              WHERE singleton = 1;
             SELECT mdk_storage_work_touched();
         END;
         CREATE TEMP TRIGGER IF NOT EXISTS storage_work_media_file_del
         AFTER DELETE ON main.media_files
         BEGIN
             SELECT mdk_storage_work_touched();
         END;
         CREATE TEMP TRIGGER IF NOT EXISTS storage_work_attachment_partial_del
         AFTER DELETE ON main.attachment_partial
         BEGIN
             SELECT mdk_storage_work_touched();
         END;",
    )
    .storage()?;
    Ok(tracker)
}

impl SqliteAccountStorage {
    /// Install a coalesced post-commit observer for background storage work
    /// (`attachment_worker_demand` inserts/updates and `media_files` /
    /// `attachment_partial` deletes), shared by every clone of this handle.
    ///
    /// Invoked strictly after a transaction commits, with no SQLite connection
    /// or transaction lock held; rolled-back transactions and rolled-back
    /// savepoints emit nothing. `None` clears the observer. The callback must
    /// not panic.
    pub fn set_storage_work_observer(&self, observer: Option<StorageWorkObserver>) {
        self.storage_work.set_observer(observer);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::avatar_cache::{AvatarFileImage, AvatarImageFormat, AvatarPublication};
    use crate::app::media_catalog::SqliteMediaCatalog;
    use crate::{AttachmentPartialIdentity, StoredAppEvent};
    use cgka_traits::storage::StorageProvider;
    use media_store::{
        Category, CheckpointTarget as _, FileId, FileKey, MediaCatalog as _, NewFile,
    };
    use sha2::Digest as _;

    fn record_signals() -> (Arc<Mutex<Vec<StorageWorkSignal>>>, StorageWorkObserver) {
        let log = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&log);
        let observer: StorageWorkObserver = Arc::new(move |signal| {
            sink.lock().unwrap().push(signal);
        });
        (log, observer)
    }

    fn seed_group(storage: &SqliteAccountStorage, group_id_hex: &str) {
        storage
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO account_groups (group_id_hex, endpoint, pending_confirmation, updated_at)
                 VALUES (?1, 'wss://relay.example', 0, 1)",
                [group_id_hex],
            )
            .unwrap();
    }

    fn sample_imeta_tag(seed: u8) -> Vec<String> {
        let hash = format!("{seed:02x}").repeat(32);
        let nonce = format!("{seed:02x}").repeat(12);
        vec![
            "imeta".into(),
            "v mip04-v2".into(),
            format!("locator blossom-v1 https://media.example/{hash}"),
            format!("ciphertext_sha256 {hash}"),
            format!("plaintext_sha256 {hash}"),
            format!("nonce {nonce}"),
            "m image/png".into(),
            "filename photo.png".into(),
        ]
    }

    fn sample_attachment_event(
        group_id_hex: &str,
        message_id_hex: &str,
        seed: u8,
    ) -> StoredAppEvent {
        StoredAppEvent {
            group_id_hex: group_id_hex.to_owned(),
            message_id_hex: message_id_hex.to_owned(),
            source_message_id_hex: Some(format!("{:02x}", seed.wrapping_add(1)).repeat(32)),
            source_epoch: Some(0),
            direction: "received".into(),
            sender: "aa".repeat(32),
            plaintext: String::new(),
            kind: 9,
            tags: vec![sample_imeta_tag(seed)],
            recorded_at: 100,
            received_at: 100,
            origin_commit_id: None,
            moderation_grant: false,
        }
    }

    /// Committing an insert or update on `attachment_worker_demand` fires the
    /// observer once per commit, while deleting/acknowledging demand does not.
    #[test]
    fn committed_attachment_demand_insert_and_update_fire_observer_once_per_commit() {
        let storage = SqliteAccountStorage::in_memory().unwrap();
        let group = "22".repeat(16);
        seed_group(&storage, &group);

        let (signals, observer) = record_signals();
        storage.set_storage_work_observer(Some(observer));

        // Trigger-driven INSERT into `attachment_worker_demand` via `record_app_event`.
        let msg = "33".repeat(32);
        storage
            .app_storage()
            .record_app_event(&sample_attachment_event(&group, &msg, 0x41))
            .unwrap();
        assert_eq!(
            *signals.lock().unwrap(),
            vec![StorageWorkSignal {
                attachment_demand: true,
                media_cleanup: false,
            }]
        );
        signals.lock().unwrap().clear();

        // Trigger-driven UPDATE (ON CONFLICT DO UPDATE) on `attachment_worker_demand`.
        storage
            .lock()
            .unwrap()
            .execute(
                "UPDATE attachment_worker_demand SET generation = randomblob(16)
                 WHERE group_id_hex = ?1 AND message_id_hex = ?2",
                rusqlite::params![&group, &msg],
            )
            .unwrap();
        assert_eq!(
            *signals.lock().unwrap(),
            vec![StorageWorkSignal {
                attachment_demand: true,
                media_cleanup: false,
            }]
        );
        signals.lock().unwrap().clear();

        // Acknowledging (DELETE FROM attachment_worker_demand) must NOT fire a wake.
        let demand = storage
            .app_storage()
            .attachment_worker_demands(16)
            .unwrap()
            .pop()
            .unwrap();
        storage
            .app_storage()
            .acknowledge_attachment_worker_demand(&demand)
            .unwrap();
        assert!(signals.lock().unwrap().is_empty());
    }

    /// Committing deletes on `media_files` (direct and via `avatar_assets ->
    /// avatar_file_refs -> media_files` cascade) or `attachment_partial` fires
    /// the observer once per commit, and one transaction performing both demand
    /// and media delete coalesces into a single callback.
    #[test]
    fn committed_media_and_partial_deletes_and_cascades_fire_observer_once_per_commit() {
        let storage = SqliteAccountStorage::in_memory().unwrap();
        let app = storage.app_storage();
        let group = "44".repeat(16);
        seed_group(&storage, &group);

        let (signals, observer) = record_signals();
        storage.set_storage_work_observer(Some(observer));

        // 1. Direct `media_files` delete via `abandon_pending`.
        let media_dir = tempfile::tempdir().unwrap();
        let catalog = SqliteMediaCatalog::new(app.clone());
        let media = media_store::MediaStore::new(media_dir.path(), catalog.clone());
        let id1 = FileId([1; 16]);
        catalog
            .insert_pending(&NewFile {
                id: id1,
                key: FileKey::from_bytes([2; 32]),
                category: Category::Retained,
                byte_len: 32,
                digest: [3; 32],
                created_at: 10,
            })
            .unwrap();
        assert!(signals.lock().unwrap().is_empty());
        assert!(catalog.abandon_pending(id1).unwrap());
        assert_eq!(
            *signals.lock().unwrap(),
            vec![StorageWorkSignal {
                attachment_demand: false,
                media_cleanup: true,
            }]
        );
        signals.lock().unwrap().clear();

        // 2. Cascade delete via `clear_avatar_cache` (`avatar_assets ->
        //    avatar_file_refs -> avatar_file_refs_last -> DELETE FROM media_files`).
        let _avatar_ref = app
            .request_avatar_acquisition(
                "chat:cascade",
                &crate::SelectedAvatar::RemoteImage {
                    url: "https://example.com/a.png".into(),
                    cache_key: "cascade".into(),
                },
                true,
            )
            .unwrap()
            .unwrap();
        let avatar_job = app.claim_avatar_acquisition(100).unwrap().unwrap();
        let pub_target = AvatarPublication::for_acquisition(
            app.clone(),
            &avatar_job,
            AvatarFileImage::new(64, AvatarImageFormat::Png, 16, 16).unwrap(),
            None,
        )
        .unwrap();
        let avatar_bytes = [0x42u8; 64];
        let avatar_digest: [u8; 32] = sha2::Sha256::digest(avatar_bytes).into();
        assert!(matches!(
            media
                .publish(
                    &pub_target,
                    Category::Cache,
                    &mut std::io::Cursor::new(avatar_bytes),
                    avatar_bytes.len() as u64,
                    avatar_digest,
                    100,
                    &|| false,
                )
                .unwrap(),
            media_store::PublishOutcome::Published(_)
        ));
        assert!(signals.lock().unwrap().is_empty());

        app.clear_avatar_cache().unwrap();
        assert_eq!(
            *signals.lock().unwrap(),
            vec![StorageWorkSignal {
                attachment_demand: false,
                media_cleanup: true,
            }]
        );
        signals.lock().unwrap().clear();

        // 3. `attachment_partial` delete.
        let msg = "55".repeat(32);
        app.record_app_event(&sample_attachment_event(&group, &msg, 0x51))
            .unwrap();
        signals.lock().unwrap().clear();
        let demand = app.attachment_worker_demands(16).unwrap().pop().unwrap();
        app.request_automatic_acquisition(&demand.group_id_hex, &demand.entry, [0x51; 32], 100)
            .unwrap();
        app.acknowledge_attachment_worker_demand(&demand).unwrap();
        let asset = app.due_attachment_acquisitions(100, 1).unwrap().remove(0);
        let job = app
            .claim_attachment_acquisition(&asset, 100, 500)
            .unwrap()
            .unwrap();
        let identity = AttachmentPartialIdentity {
            ciphertext_digest: [0x11; 32],
            locator_digest: [0x22; 32],
            etag: "\"v1\"".into(),
            total: 1024,
        };
        let target = app.attachment_checkpoint(&job, identity, || 100);
        assert!(media.checkpoint_append(&target, 0, &[0u8; 128]).unwrap());
        let (wire, _) = target.current().unwrap().unwrap();
        assert!(signals.lock().unwrap().is_empty());

        assert_eq!(target.clear().unwrap(), Some(wire));
        assert_eq!(
            *signals.lock().unwrap(),
            vec![StorageWorkSignal {
                attachment_demand: false,
                media_cleanup: true,
            }]
        );
        signals.lock().unwrap().clear();

        // 4. One transaction doing BOTH demand insert and media delete coalesces into one callback.
        let id3 = FileId([7; 16]);
        catalog
            .insert_pending(&NewFile {
                id: id3,
                key: FileKey::from_bytes([8; 32]),
                category: Category::Retained,
                byte_len: 32,
                digest: [9; 32],
                created_at: 200,
            })
            .unwrap();
        storage
            .with_transaction(|tx| {
                tx.app_storage().record_app_event(&sample_attachment_event(
                    &group,
                    &"66".repeat(32),
                    0x61,
                ))?;
                let _ = SqliteMediaCatalog::new(tx.app_storage()).abandon_pending(id3);
                StorageResult::Ok(())
            })
            .unwrap();
        assert_eq!(
            *signals.lock().unwrap(),
            vec![StorageWorkSignal {
                attachment_demand: true,
                media_cleanup: true,
            }]
        );
    }

    /// Rolled-back transactions and rolled-back savepoints inside a committing
    /// outer transaction must emit zero storage-work notifications.
    #[test]
    fn rolled_back_transactions_and_savepoints_emit_zero_notifications() {
        let storage = SqliteAccountStorage::in_memory().unwrap();
        let app = storage.app_storage();
        let group = "77".repeat(16);
        seed_group(&storage, &group);

        let catalog = SqliteMediaCatalog::new(app.clone());
        let id = FileId([10; 16]);
        catalog
            .insert_pending(&NewFile {
                id,
                key: FileKey::from_bytes([11; 32]),
                category: Category::Retained,
                byte_len: 32,
                digest: [12; 32],
                created_at: 10,
            })
            .unwrap();
        let msg = "88".repeat(32);
        app.record_app_event(&sample_attachment_event(&group, &msg, 0x81))
            .unwrap();
        let demand = app.attachment_worker_demands(16).unwrap().pop().unwrap();
        app.request_automatic_acquisition(&demand.group_id_hex, &demand.entry, [0x81; 32], 100)
            .unwrap();
        app.acknowledge_attachment_worker_demand(&demand).unwrap();
        let asset = app.due_attachment_acquisitions(100, 1).unwrap().remove(0);
        let job = app
            .claim_attachment_acquisition(&asset, 100, 500)
            .unwrap()
            .unwrap();
        let identity = AttachmentPartialIdentity {
            ciphertext_digest: [0x31; 32],
            locator_digest: [0x32; 32],
            etag: "\"rb\"".into(),
            total: 512,
        };
        let target = app.attachment_checkpoint(&job, identity, || 100);
        let media_dir = tempfile::tempdir().unwrap();
        let media =
            media_store::MediaStore::new(media_dir.path(), SqliteMediaCatalog::new(app.clone()));
        assert!(media.checkpoint_append(&target, 0, &[0u8; 64]).unwrap());

        let (signals, observer) = record_signals();
        storage.set_storage_work_observer(Some(observer));

        // 1. Rolled-back outer transaction modifying all three tables emits ZERO wakes.
        let rolled_back: StorageResult<()> = storage.with_transaction(|tx| {
            tx.app_storage().record_app_event(&sample_attachment_event(
                &group,
                &"99".repeat(32),
                0x91,
            ))?;
            tx.lock()?
                .execute("DELETE FROM media_files WHERE id = ?1", [&id.0[..]])
                .storage()?;
            tx.lock()?
                .execute("DELETE FROM attachment_partial", [])
                .storage()?;
            Err(cgka_traits::storage::StorageError::Backend(
                "intentional rollback".into(),
            ))
        });
        assert!(rolled_back.is_err());
        assert!(
            signals.lock().unwrap().is_empty(),
            "rolled-back transaction must emit zero notifications"
        );

        // 2. Rolled-back savepoint inside a committing outer transaction emits ZERO wakes.
        storage
            .with_transaction(|tx| {
                let savepoint_err: StorageResult<()> = tx.connection.with_savepoint(|| {
                    tx.app_storage().record_app_event(&sample_attachment_event(
                        &group,
                        &"ab".repeat(32),
                        0xab,
                    ))?;
                    tx.lock()?
                        .execute("DELETE FROM media_files WHERE id = ?1", [&id.0[..]])
                        .storage()?;
                    Err(cgka_traits::storage::StorageError::Backend(
                        "savepoint rollback".into(),
                    ))
                });
                assert!(savepoint_err.is_err());
                // Commit an unrelated row in the outer transaction.
                tx.app_storage()
                    .set_attachment_keep_media(crate::AttachmentKeepMedia::ThirtyDays)?;
                StorageResult::Ok(())
            })
            .unwrap();
        assert!(
            signals.lock().unwrap().is_empty(),
            "rolled-back savepoint inside committing outer tx must emit zero notifications"
        );
    }

    /// Observers run strictly after commit with neither the connection lock nor
    /// the transaction owner held, so re-entering storage on the same thread or
    /// a spawned thread succeeds without deadlocking.
    #[test]
    fn observer_runs_after_commit_without_holding_sqlite_locks() {
        let storage = SqliteAccountStorage::in_memory().unwrap();
        let app = storage.app_storage();
        let catalog = SqliteMediaCatalog::new(app.clone());
        let id1 = FileId([20; 16]);
        let id2 = FileId([21; 16]);
        for id in [id1, id2] {
            catalog
                .insert_pending(&NewFile {
                    id,
                    key: FileKey::from_bytes([22; 32]),
                    category: Category::Retained,
                    byte_len: 16,
                    digest: [23; 32],
                    created_at: 10,
                })
                .unwrap();
        }

        let observed_epochs = Arc::new(Mutex::new(Vec::new()));
        let epochs_sink = Arc::clone(&observed_epochs);
        let reenter = storage.clone();
        storage.set_storage_work_observer(Some(Arc::new(move |signal| {
            assert!(signal.media_cleanup);
            // Same-thread re-entry proves neither `CloseableConnection::slot`
            // nor `SharedConnectionInner::transaction_owner` is held.
            let epoch = reenter.app_storage().media_cleanup_epoch().unwrap();
            // Cross-thread re-entry proves no thread-local or mutex lock blocks other threads.
            let bg = reenter.clone();
            let bg_epoch =
                std::thread::spawn(move || bg.app_storage().media_cleanup_epoch().unwrap())
                    .join()
                    .unwrap();
            assert_eq!(epoch, bg_epoch);
            epochs_sink.lock().unwrap().push(epoch);
        })));

        // Path A: explicit `with_transaction`.
        storage
            .with_transaction(|tx| {
                assert!(
                    SqliteMediaCatalog::new(tx.app_storage())
                        .abandon_pending(id1)
                        .unwrap()
                );
                StorageResult::Ok(())
            })
            .unwrap();
        // Path B: direct autocommit statement outside `with_transaction`.
        storage
            .lock()
            .unwrap()
            .execute("DELETE FROM media_files WHERE id = ?1", [&id2.0[..]])
            .unwrap();

        assert_eq!(*observed_epochs.lock().unwrap(), vec![1, 2]);
    }
}

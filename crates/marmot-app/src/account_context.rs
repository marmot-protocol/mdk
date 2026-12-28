//! One owner for each account's in-memory state (mdk#4936).

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use nostr_directory::DirectoryCache;
use storage_sqlite::{SqliteAccountStorage, StorageWorkObserver};
use tokio::sync::watch;

use crate::lock_order::{OrderedMutex, OrderedMutexGuard, StorageLockRank};
use crate::media::legacy_migration::SharedLegacyMigration;
use crate::moderation_reports::AccountSlot;
use crate::{AccountMediaStore, AccountOpenProgress, MarmotApp, TimelineReadPolicy};

/// Monotonic per-account counters bumped strictly post-commit when SQLite
/// triggers observe new `attachment_worker_demand` rows or `media_files` /
/// `attachment_partial` deletions (mdk#2923, mdk#3265). Monotonic counters let
/// concurrent commits across the account's connections coalesce without losing
/// either class.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct StorageWorkCounters {
    pub(crate) attachment_demand: u64,
    pub(crate) media_cleanup: u64,
}

/// What this process holds in memory for one account of its home. New state of
/// one account is a field here, not another map on `MarmotAppInner`.
///
/// State about what an identity publishes, such as its relay-list edit lock, is
/// keyed by account id on `MarmotAppInner` instead: one identity can be stored
/// under two labels.
///
/// Created on first use. Removing the account drops it, so that the next account
/// under the label starts with a fresh one.
#[derive(Default)]
pub(crate) struct AccountContext {
    /// Held for one change of the block list, and for one join, which decides by
    /// that list.
    pub(crate) block_list_edit: Arc<tokio::sync::Mutex<()>>,
    /// Serialization for public sticker-pack/install mutations. Protocol truth
    /// and pending intent remain in the account SQLCipher database.
    pub(crate) sticker_edit: Arc<tokio::sync::Mutex<()>>,
    /// As `sticker_edit`, for emoji sets.
    pub(crate) emoji_set_edit: Arc<tokio::sync::Mutex<()>>,
    pub(crate) timeline_read_policy: Arc<TimelineReadPolicy>,
    /// See [`MarmotApp::account_open_progress`].
    pub(crate) open_progress: Arc<AccountOpenProgress>,
    pub(crate) moderation_reports: Arc<AccountSlot>,
    /// Coalesced post-commit storage-work wakeup channel for this account's
    /// worker (mdk#2923, mdk#3265).
    pub(crate) storage_work: watch::Sender<StorageWorkCounters>,
    pub(crate) open: OpenAccount,
}

/// What this process has open for one account, and what it has prepared there.
/// `MarmotApp::drop_account_caches` lets go of all of it when the account signs out
/// or is removed.
///
/// Each part has its own lock. Closing the media store waits for a running sweep, a
/// sweep can wait for a transaction, and a transaction can ask for `storage`.
pub(crate) struct OpenAccount {
    pub(crate) storage: OrderedMutex<Option<SqliteAccountStorage>>,
    /// The account's encrypted media store (mdk#2314), over the handle in `storage`.
    /// Its in-flight set and sweep cursor are per instance, so every caller shares
    /// this one.
    pub(crate) media_store: OrderedMutex<Option<AccountMediaStore>>,
    /// What this process's legacy attachment migration batches saw (mdk#2314 step 6).
    pub(crate) legacy_media_migration: OrderedMutex<SharedLegacyMigration>,
    pub(crate) directory: OrderedMutex<Option<DirectoryCache>>,
    /// Whether the account's state was prepared for use. Read and written only under
    /// `MarmotAppInner::account_preparation`.
    pub(crate) ready: AtomicBool,
    pub(crate) chat_list: OrderedMutex<ChatListPreparation>,
}

impl Default for OpenAccount {
    fn default() -> Self {
        Self {
            storage: OrderedMutex::new(StorageLockRank::AccountStorageCache, None),
            media_store: OrderedMutex::new(StorageLockRank::MediaStoreCache, None),
            legacy_media_migration: OrderedMutex::new(
                StorageLockRank::StorageCacheLeaf,
                SharedLegacyMigration::default(),
            ),
            directory: OrderedMutex::new(StorageLockRank::StorageCacheLeaf, None),
            ready: AtomicBool::new(false),
            chat_list: OrderedMutex::new(
                StorageLockRank::StorageCacheLeaf,
                ChatListPreparation::default(),
            ),
        }
    }
}

impl OpenAccount {
    /// Hold `storage` in place as the account's current handle until the caller
    /// publishes its result. `None` once the account let go of it.
    pub(crate) fn lock_current_storage(
        &self,
        storage: &SqliteAccountStorage,
    ) -> Option<OrderedMutexGuard<'_, Option<SqliteAccountStorage>>> {
        let current = self.storage.lock();
        current
            .as_ref()
            .is_some_and(|current| current.shares_connection_with(storage))
            .then_some(current)
    }
}

/// For which state of the account its chat list is prepared, as generations rather
/// than a flag. Each invalidation advances the generation; a preparation records the
/// generation it snapshotted before it read anything. So an invalidation that lands
/// during a preparation survives it (mdk#2923).
///
/// Generations never go back, also when the account signs out: a preparation that is
/// still running then holds an older snapshot and can never cover a later invalidation.
#[derive(Default)]
pub(crate) struct ChatListPreparation {
    generation: u64,
    /// The newest generation this process prepared the list for.
    prepared: Option<u64>,
}

impl ChatListPreparation {
    /// Make the next read rebuild the list.
    pub(crate) fn invalidate(&mut self) {
        self.generation += 1;
    }

    /// Whether an invalidation is newer than the last preparation.
    pub(crate) fn is_stale(&self) -> bool {
        self.generation > self.prepared.unwrap_or(0)
    }

    /// Whether a read can use the list as it is.
    pub(crate) fn is_current(&self) -> bool {
        self.prepared == Some(self.generation)
    }

    /// The generation a preparation starting now covers.
    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    /// A preparation that snapshotted `generation` finished. Concurrent ones can finish
    /// out of order, so the newest snapshot wins.
    pub(crate) fn record_prepared(&mut self, generation: u64) {
        self.prepared = self.prepared.max(Some(generation));
    }

    #[cfg(test)]
    pub(crate) fn was_ever_prepared(&self) -> bool {
        self.prepared.is_some()
    }
}

impl MarmotApp {
    /// The one context of the account `label`, shared by every clone of this
    /// app. It takes the account's own label: an npub or another reference to
    /// the account would get a context of its own.
    pub(crate) fn account_context(&self, label: &str) -> Arc<AccountContext> {
        let mut contexts = self.inner.account_contexts.lock();
        if let Some(context) = contexts.get(label) {
            return context.clone();
        }
        contexts.entry(label.to_owned()).or_default().clone()
    }

    /// Give `label` a fresh context once its account is deleted. Call it with the
    /// account's databases blocked, so that a waiting opener finds the fresh one.
    ///
    /// `deleted` says that the deletion succeeded. One that failed can have deleted the
    /// account all the same, so then its folder decides. The folder is not asked first: a
    /// login can already have put the account back.
    ///
    /// Only the edit locks stay: an edit that is still running keeps the next account's
    /// edits waiting.
    pub(crate) fn drop_deleted_account_context(&self, label: &str, deleted: bool) {
        if !deleted && !matches!(self.account_dir(label).try_exists(), Ok(false)) {
            return;
        }
        if let Some(context) = self.inner.account_contexts.lock().get_mut(label) {
            *context = Arc::new(AccountContext {
                block_list_edit: context.block_list_edit.clone(),
                sticker_edit: context.sticker_edit.clone(),
                emoji_set_edit: context.emoji_set_edit.clone(),
                ..AccountContext::default()
            });
        }
    }

    /// Post-commit observer wired onto every `SqliteAccountStorage` opened for
    /// `label`. Never locks SQLite or blocks; only advances the per-account
    /// monotonic watch counters.
    pub(crate) fn storage_work_observer(&self, label: &str) -> StorageWorkObserver {
        let sender = self.account_context(label).storage_work.clone();
        Arc::new(move |signal| {
            if signal.is_empty() {
                return;
            }
            sender.send_modify(|counters| {
                if signal.attachment_demand {
                    counters.attachment_demand = counters.attachment_demand.wrapping_add(1);
                }
                if signal.media_cleanup {
                    counters.media_cleanup = counters.media_cleanup.wrapping_add(1);
                }
            });
        })
    }

    pub(crate) fn subscribe_storage_work(
        &self,
        label: &str,
    ) -> watch::Receiver<StorageWorkCounters> {
        self.account_context(label).storage_work.subscribe()
    }

    pub(crate) fn storage_work_media_cleanup(&self, label: &str) -> u64 {
        self.account_context(label)
            .storage_work
            .borrow()
            .media_cleanup
    }
}

#[cfg(test)]
mod tests {
    use marmot_account::{AccountHome, AccountHomeError, AccountSetupKind, AccountSetupPhase};

    use super::*;

    fn app_with_alice(dir: &tempfile::TempDir) -> (MarmotApp, AccountHome) {
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
        let home = app.account_home();
        home.create_account("alice").unwrap();
        (app, home)
    }

    fn locked_vault() -> AccountHomeError {
        AccountHomeError::SecretStore("locked".into())
    }

    /// The label's next account must not meet what the last one left, such as a report
    /// fence its teardown still holds. An account that stays needs all of it.
    #[test]
    fn only_an_account_that_is_gone_gives_up_its_context() {
        type Deletion = fn(&MarmotApp);
        let deletions: [(&str, Deletion, bool); 6] = [
            (
                "removed",
                |app| {
                    app.evict_and_remove_account("alice", |home| home.remove_account("alice"))
                        .unwrap();
                },
                true,
            ),
            (
                "removed, and added again at once",
                |app| {
                    app.evict_and_remove_account("alice", |home| {
                        home.remove_account("alice")?;
                        home.create_account("alice").map(drop)
                    })
                    .unwrap();
                },
                true,
            ),
            (
                "removed, but its secret could not be deleted",
                |app| {
                    app.evict_and_remove_account("alice", |home| {
                        home.remove_account("alice")?;
                        Err::<(), _>(locked_vault())
                    })
                    .unwrap_err();
                },
                true,
            ),
            (
                "not removed",
                |app| {
                    app.evict_and_remove_account("alice", |_| Err::<(), _>(locked_vault()))
                        .unwrap_err();
                },
                false,
            ),
            (
                "setup rolled back",
                |app| {
                    let home = app.account_home();
                    let alice = home.account("alice").unwrap();
                    home.begin_account_setup_with(
                        &alice,
                        false,
                        AccountSetupKind::GeneratedIdentity,
                        AccountSetupPhase::LocalStateCreated,
                    )
                    .unwrap();
                    app.rollback_unpublished_account_setup(&alice).unwrap();
                },
                true,
            ),
            (
                "no setup to roll back",
                |app| {
                    let alice = app.account_home().account("alice").unwrap();
                    app.rollback_unpublished_account_setup(&alice).unwrap();
                },
                false,
            ),
        ];
        for (case, delete, gone) in deletions {
            let dir = tempfile::tempdir().unwrap();
            let (app, _home) = app_with_alice(&dir);
            let edit_locks = || {
                let context = app.account_context("alice");
                [
                    context.block_list_edit.clone(),
                    context.sticker_edit.clone(),
                    context.emoji_set_edit.clone(),
                ]
            };
            let before = app.account_context("alice");
            let _running_edits = edit_locks().map(|edit| edit.try_lock_owned().unwrap());

            delete(&app);

            let now = app.account_context("alice");
            assert_eq!(
                [
                    Arc::ptr_eq(&before, &now),
                    Arc::ptr_eq(&before.timeline_read_policy, &now.timeline_read_policy),
                    Arc::ptr_eq(&before.open_progress, &now.open_progress),
                    Arc::ptr_eq(&before.moderation_reports, &now.moderation_reports),
                ],
                [!gone; 4],
                "{case}"
            );
            for edit in edit_locks() {
                assert!(
                    edit.try_lock().is_err(),
                    "{case}: a running edit keeps the next one waiting"
                );
            }
        }
    }

    /// An opener can wait for a removal and get the lock once the label has a new
    /// account. Its handle must go where that account's callers look, or they open a
    /// second one and nothing ever evicts the first.
    #[test]
    fn an_opener_that_waited_for_a_removal_opens_for_the_next_account() {
        type Open = fn(&MarmotApp);
        type Cached = fn(&MarmotApp) -> bool;
        let openers: [(&str, Open, Cached); 2] = [
            (
                crate::SESSION_DB_FILE,
                |app| drop(app.account_storage("alice").unwrap()),
                |app| app.account_storage_cached_for_test("alice"),
            ),
            (
                crate::APP_CACHE_DB_FILE,
                |app| {
                    let alice = app.account_home().account("alice").unwrap();
                    drop(app.directory_cache_for_account(&alice).unwrap());
                },
                |app| app.directory_cache_cached_for_test("alice"),
            ),
        ];
        for (database, open, cached) in openers {
            let dir = tempfile::tempdir().unwrap();
            let (app, home) = app_with_alice(&dir);
            let lock =
                crate::sqlcipher::database_open_lock(&home.account_dir("alice").join(database));
            std::thread::scope(|scope| {
                app.evict_and_remove_account("alice", |home| {
                    let opener = scope.spawn(|| open(&app));
                    // It has looked for a cached handle once it shares the lock with the
                    // removal and this test.
                    while Arc::strong_count(&lock) < 3 {
                        assert!(!opener.is_finished(), "{database}: the opener never waited");
                        std::thread::yield_now();
                    }
                    home.remove_account("alice")?;
                    home.create_account("alice").map(drop)
                })
                .unwrap();
            });
            assert!(cached(&app), "{database}");
        }
    }
}

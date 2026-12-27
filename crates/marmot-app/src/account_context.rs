//! One owner for each account's in-memory state (mdk#4936).

use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, MutexGuard};

use nostr_directory::DirectoryCache;
use storage_sqlite::SqliteAccountStorage;

use crate::media::legacy_migration::SharedLegacyMigration;
use crate::moderation_reports::AccountSlot;
use crate::{AccountMediaStore, AccountOpenProgress, MarmotApp, TimelineReadPolicy, lock};

/// What this process holds in memory for one account of its home. New state of
/// one account is a field here, not another map on `MarmotAppInner`.
///
/// State about what an identity publishes, such as its relay-list edit lock, is
/// keyed by account id on `MarmotAppInner` instead: one identity can be stored
/// under two labels.
///
/// Created on first use; it then stays until the process ends, also when the
/// account is removed.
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
    pub(crate) open: OpenAccount,
}

/// What this process has open for one account, and what it has prepared there.
/// `MarmotApp::drop_account_caches` lets go of all of it when the account signs out
/// or is removed.
///
/// Each part has its own lock. Closing the media store waits for a running sweep, a
/// sweep can wait for a transaction, and a transaction can ask for `storage`.
#[derive(Default)]
pub(crate) struct OpenAccount {
    pub(crate) storage: Mutex<Option<SqliteAccountStorage>>,
    /// The account's encrypted media store (mdk#2314), over the handle in `storage`.
    /// Its in-flight set and sweep cursor are per instance, so every caller shares
    /// this one.
    pub(crate) media_store: Mutex<Option<AccountMediaStore>>,
    /// What this process's legacy attachment migration batches saw (mdk#2314 step 6).
    pub(crate) legacy_media_migration: Mutex<SharedLegacyMigration>,
    pub(crate) directory: Mutex<Option<DirectoryCache>>,
    /// Whether the account's state was prepared for use. Read and written only under
    /// `MarmotAppInner::account_preparation`.
    pub(crate) ready: AtomicBool,
    pub(crate) chat_list: Mutex<ChatListPreparation>,
}

impl OpenAccount {
    /// Hold `storage` in place as the account's current handle until the caller
    /// publishes its result. `None` once the account let go of it.
    pub(crate) fn lock_current_storage(
        &self,
        storage: &SqliteAccountStorage,
    ) -> Option<MutexGuard<'_, Option<SqliteAccountStorage>>> {
        let current = lock(&self.storage);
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
        let mut contexts = lock(&self.inner.account_contexts);
        if let Some(context) = contexts.get(label) {
            return context.clone();
        }
        contexts.entry(label.to_owned()).or_default().clone()
    }
}

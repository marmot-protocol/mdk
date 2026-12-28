//! Runtime-enforced lock hierarchy for `marmot-app`'s storage lifecycle.
//!
//! Every blocking acquisition checks a thread-local table of ranks currently
//! held by this thread and panics immediately — in release builds as well as
//! debug builds — if the thread already holds a lock at the same or higher
//! rank. That catches lock-order inversions and same-rank re-entry (including
//! nested `RwLock::read` on `storage_lifecycle`, which deadlocks if a
//! `close_storage` writer queues between the two reads) deterministically on a
//! single thread.

use std::cell::Cell;
use std::marker::PhantomData;
use std::ops::{Deref, DerefMut};
use std::sync::{Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};
#[cfg(test)]
use std::sync::{PoisonError, TryLockError};

/// Strict acquisition order for `std::sync` locks in the storage lifecycle.
///
/// Always acquire strictly lower ranks before higher ranks; never re-enter
/// the same rank on the same thread via a blocking call.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub(crate) enum StorageLockRank {
    /// `AccountContext::preparation` — one per account; serializes its setup
    /// preparation and eviction/deletion ahead of storage admission and opens.
    AccountPreparation = 0,
    /// `MarmotAppInner::storage_lifecycle` — read-locked by database/media/root
    /// admission; write-locked by terminal `close_storage`.
    StorageLifecycle = 1,
    /// Per-path `DatabaseOpenLock` for account storage (`session.sqlite`).
    AccountDatabaseOpen = 2,
    /// Per-path `DatabaseOpenLock` for directory caches (`app-cache.sqlite3`).
    DirectoryDatabaseOpen = 3,
    /// `MarmotAppInner::account_contexts` — map of per-label `AccountContext`s.
    AccountContexts = 4,
    /// `OpenAccount::media_store` — per-account `MediaStore` slot (locked
    /// before `OpenAccount::storage` in `account_media_store` and before
    /// `CloseRegistry` in `account_media_store` and `drop_account_caches_under`).
    MediaStoreCache = 5,
    /// `OpenAccount::storage` — cached per-account `SqliteAccountStorage`
    /// handle (locked under `MediaStoreCache` in `account_media_store` and
    /// held across `OpenAccount::chat_list` in `prepare_chat_list_projection`).
    AccountStorageCache = 6,
    /// Leaf storage/cache/closer locks that never nest with each other:
    /// `OpenAccount::{directory, legacy_media_migration, prepared_for, chat_list}`,
    /// `MarmotAppInner::{shared_storage, root_runtime_lease, nip46_adoptions}`,
    /// and `RootClosers::closers`.
    StorageCacheLeaf = 7,
    /// `CloseRegistry::closers` — innermost leaf lock, acquired under
    /// `MediaStoreCache` (`account_media_store`, `drop_account_caches_under`)
    /// and under `StorageCacheLeaf` when `nip46_adoptions` drops finished
    /// `Nip46Session` handles.
    CloseRegistry = 8,
}

impl StorageLockRank {
    const COUNT: usize = 9;

    const fn from_index(index: usize) -> Self {
        match index {
            0 => Self::AccountPreparation,
            1 => Self::StorageLifecycle,
            2 => Self::AccountDatabaseOpen,
            3 => Self::DirectoryDatabaseOpen,
            4 => Self::AccountContexts,
            5 => Self::MediaStoreCache,
            6 => Self::AccountStorageCache,
            7 => Self::StorageCacheLeaf,
            8 => Self::CloseRegistry,
            _ => unreachable!(),
        }
    }
}

thread_local! {
    static HELD: Cell<[u32; StorageLockRank::COUNT]> = const { Cell::new([0; StorageLockRank::COUNT]) };
}

fn check_order(rank: StorageLockRank) {
    HELD.with(|held| {
        let counts = held.get();
        for (index, &count) in counts.iter().enumerate().skip(rank as usize) {
            if count > 0 {
                let held_rank = StorageLockRank::from_index(index);
                panic!("lock order: cannot acquire {rank:?} while holding {held_rank:?}");
            }
        }
    });
}

struct Held {
    rank: StorageLockRank,
    // Guards are `!Send`; keep `Held` `!Send` so `Drop` always decrements the
    // same thread's `HELD` slot that `enter` incremented.
    _not_send: PhantomData<*const ()>,
}

impl Held {
    fn enter(rank: StorageLockRank) -> Self {
        HELD.with(|held| {
            let mut counts = held.get();
            counts[rank as usize] = counts[rank as usize]
                .checked_add(1)
                .expect("storage lock rank hold count overflow");
            held.set(counts);
        });
        Self {
            rank,
            _not_send: PhantomData,
        }
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        HELD.with(|held| {
            let mut counts = held.get();
            debug_assert!(counts[self.rank as usize] > 0);
            counts[self.rank as usize] = counts[self.rank as usize].saturating_sub(1);
            held.set(counts);
        });
    }
}

/// A `std::sync::Mutex` tagged with its [`StorageLockRank`].
pub(crate) struct OrderedMutex<T> {
    rank: StorageLockRank,
    inner: Mutex<T>,
}

/// Guard returned by [`OrderedMutex::lock`].
///
/// Field order matters: `guard` drops first (releasing the OS mutex) before
/// `_held` decrements the thread-local rank count.
pub(crate) struct OrderedMutexGuard<'a, T> {
    guard: MutexGuard<'a, T>,
    _held: Held,
}

impl<T> OrderedMutex<T> {
    pub(crate) const fn new(rank: StorageLockRank, value: T) -> Self {
        Self {
            rank,
            inner: Mutex::new(value),
        }
    }

    pub(crate) fn lock(&self) -> OrderedMutexGuard<'_, T> {
        check_order(self.rank);
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        OrderedMutexGuard {
            guard,
            _held: Held::enter(self.rank),
        }
    }
}

impl<T> Deref for OrderedMutexGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl<T> DerefMut for OrderedMutexGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

/// A `std::sync::RwLock` tagged with its [`StorageLockRank`].
pub(crate) struct OrderedRwLock<T> {
    rank: StorageLockRank,
    inner: RwLock<T>,
}

/// Read guard returned by [`OrderedRwLock::read`] and [`OrderedRwLock::try_read`].
pub(crate) struct OrderedRwLockReadGuard<'a, T> {
    guard: RwLockReadGuard<'a, T>,
    _held: Held,
}

/// Write guard returned by [`OrderedRwLock::write`] and [`OrderedRwLock::try_write`].
pub(crate) struct OrderedRwLockWriteGuard<'a, T> {
    guard: RwLockWriteGuard<'a, T>,
    _held: Held,
}

impl<T> OrderedRwLock<T> {
    pub(crate) const fn new(rank: StorageLockRank, value: T) -> Self {
        Self {
            rank,
            inner: RwLock::new(value),
        }
    }

    pub(crate) fn read(&self) -> OrderedRwLockReadGuard<'_, T> {
        check_order(self.rank);
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        OrderedRwLockReadGuard {
            guard,
            _held: Held::enter(self.rank),
        }
    }

    pub(crate) fn write(&self) -> OrderedRwLockWriteGuard<'_, T> {
        check_order(self.rank);
        let guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        OrderedRwLockWriteGuard {
            guard,
            _held: Held::enter(self.rank),
        }
    }

    /// Non-blocking read attempt. Skips the pre-lock rank check because
    /// `try_read` never waits, but still records the rank while the guard is
    /// held so any nested blocking lock obeys the hierarchy.
    #[cfg(test)]
    pub(crate) fn try_read(
        &self,
    ) -> Result<OrderedRwLockReadGuard<'_, T>, TryLockError<OrderedRwLockReadGuard<'_, T>>> {
        match self.inner.try_read() {
            Ok(guard) => Ok(OrderedRwLockReadGuard {
                guard,
                _held: Held::enter(self.rank),
            }),
            Err(TryLockError::Poisoned(poisoned)) => Err(TryLockError::Poisoned(PoisonError::new(
                OrderedRwLockReadGuard {
                    guard: poisoned.into_inner(),
                    _held: Held::enter(self.rank),
                },
            ))),
            Err(TryLockError::WouldBlock) => Err(TryLockError::WouldBlock),
        }
    }

    /// Non-blocking write attempt. Skips the pre-lock rank check because
    /// `try_write` never waits, but still records the rank while the guard is
    /// held so any nested blocking lock obeys the hierarchy.
    #[cfg(test)]
    pub(crate) fn try_write(
        &self,
    ) -> Result<OrderedRwLockWriteGuard<'_, T>, TryLockError<OrderedRwLockWriteGuard<'_, T>>> {
        match self.inner.try_write() {
            Ok(guard) => Ok(OrderedRwLockWriteGuard {
                guard,
                _held: Held::enter(self.rank),
            }),
            Err(TryLockError::Poisoned(poisoned)) => Err(TryLockError::Poisoned(PoisonError::new(
                OrderedRwLockWriteGuard {
                    guard: poisoned.into_inner(),
                    _held: Held::enter(self.rank),
                },
            ))),
            Err(TryLockError::WouldBlock) => Err(TryLockError::WouldBlock),
        }
    }
}

impl<T> Deref for OrderedRwLockReadGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl<T> Deref for OrderedRwLockWriteGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl<T> DerefMut for OrderedRwLockWriteGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strictly_increasing_storage_ranks_succeed() {
        let prep = OrderedMutex::new(StorageLockRank::AccountPreparation, ());
        let lifecycle = OrderedRwLock::new(StorageLockRank::StorageLifecycle, ());
        let account_db = OrderedMutex::new(StorageLockRank::AccountDatabaseOpen, ());
        let dir_db = OrderedMutex::new(StorageLockRank::DirectoryDatabaseOpen, ());
        let contexts = OrderedMutex::new(StorageLockRank::AccountContexts, ());
        let media = OrderedMutex::new(StorageLockRank::MediaStoreCache, ());
        let account_storage = OrderedMutex::new(StorageLockRank::AccountStorageCache, ());
        let leaf = OrderedMutex::new(StorageLockRank::StorageCacheLeaf, ());
        let close_registry = OrderedMutex::new(StorageLockRank::CloseRegistry, ());

        let _p = prep.lock();
        let _l = lifecycle.read();
        let _a = account_db.lock();
        let _d = dir_db.lock();
        let _c = contexts.lock();
        let _m = media.lock();
        let _s = account_storage.lock();
        let _f = leaf.lock();
        let _r = close_registry.lock();
    }

    #[test]
    #[should_panic(
        expected = "lock order: cannot acquire StorageLifecycle while holding AccountDatabaseOpen"
    )]
    fn acquiring_storage_lifecycle_under_database_open_lock_panics() {
        let lifecycle = OrderedRwLock::new(StorageLockRank::StorageLifecycle, ());
        let account_db = OrderedMutex::new(StorageLockRank::AccountDatabaseOpen, ());
        let _db = account_db.lock();
        let _lifecycle = lifecycle.read();
    }

    #[test]
    #[should_panic(
        expected = "lock order: cannot acquire StorageLifecycle while holding StorageLifecycle"
    )]
    fn nested_rwlock_read_panics_deterministically() {
        let lifecycle = OrderedRwLock::new(StorageLockRank::StorageLifecycle, ());
        let _outer = lifecycle.read();
        let _inner = lifecycle.read();
    }

    #[test]
    #[should_panic(
        expected = "lock order: cannot acquire AccountDatabaseOpen while holding DirectoryDatabaseOpen"
    )]
    fn inverting_database_open_locks_panics() {
        let account_db = OrderedMutex::new(StorageLockRank::AccountDatabaseOpen, ());
        let dir_db = OrderedMutex::new(StorageLockRank::DirectoryDatabaseOpen, ());
        let _dir = dir_db.lock();
        let _account = account_db.lock();
    }

    #[test]
    #[should_panic(
        expected = "lock order: cannot acquire StorageLifecycle while holding StorageLifecycle"
    )]
    fn write_while_holding_read_panics_deterministically() {
        let lifecycle = OrderedRwLock::new(StorageLockRank::StorageLifecycle, ());
        let _read = lifecycle.read();
        let _write = lifecycle.write();
    }

    #[test]
    #[should_panic(
        expected = "lock order: cannot acquire StorageLifecycle while holding StorageLifecycle"
    )]
    fn app_nested_storage_admission_panics_deterministically() {
        let dir = tempfile::tempdir().unwrap();
        let app = crate::MarmotApp::with_relays(dir.path(), Vec::new());
        let _outer = app.begin_storage_open("outer").unwrap();
        let _ = app.shared_storage();
    }

    #[test]
    fn try_read_allows_out_of_order_nonblocking_attempt_and_records_rank() {
        let lifecycle = OrderedRwLock::new(StorageLockRank::StorageLifecycle, ());
        let account_db = OrderedMutex::new(StorageLockRank::AccountDatabaseOpen, ());
        let db = account_db.lock();
        // `try_read` never blocks, so it succeeds even while holding a higher rank.
        let held_read = lifecycle.try_read().expect("uncontended try_read succeeds");
        drop(db);
        // Only `held_read` remains; a blocking acquisition at the same rank must
        // panic naming `StorageLifecycle` as both the requested and held rank.
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _nested = lifecycle.read();
        }));
        let err = caught.expect_err("nested read while try_read guard lives must panic");
        let message = err
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| err.downcast_ref::<&str>().copied())
            .unwrap_or_default();
        assert_eq!(
            message,
            "lock order: cannot acquire StorageLifecycle while holding StorageLifecycle"
        );
        drop(held_read);
        // After dropping the guard, normal order works again.
        let _ok = lifecycle.read();
    }
}

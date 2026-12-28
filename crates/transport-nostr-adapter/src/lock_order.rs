//! Runtime-enforced lock hierarchy for [`crate::finite_req`].
//!
//! Every blocking acquisition checks a thread-local table of ranks currently
//! held by this thread and panics immediately — in release builds as well as
//! debug builds — if the thread already holds a lock at the same or higher
//! rank. A deterministic panic naming both ranks turns a potential deadlock
//! into a reproducible single-threaded failure without waiting for contention.

use std::cell::Cell;
use std::marker::PhantomData;
use std::ops::{Deref, DerefMut};
use std::sync::{Mutex, MutexGuard};

/// Strict acquisition order for `std::sync::Mutex` locks in `finite_req`.
///
/// Always acquire strictly lower ranks before higher ranks; never re-enter
/// the same rank on the same thread.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub(crate) enum FiniteLockRank {
    /// `Registry::cleanup` — synchronizes shutdown and `Registered::drop`
    /// `CLOSE` task registration.
    Cleanup = 0,
    /// `Registry::requests` — active finite-request map.
    Requests = 1,
    /// `Slot::state` — per-request frame queue and binding state.
    Slot = 2,
    /// `SharedBudget::permit_state` — shared fan-out group permit state.
    SharedPermit = 3,
    /// `QueueBudget::state` — global FIFO queued-byte reservation state.
    QueueBudget = 4,
    /// `Registry::verified` — verified `(EventId, Signature)` cache.
    Verified = 5,
    /// `Registry::leftovers` — cut history replies still coming in.
    Leftovers = 6,
    /// `Registry::pages` — reduced slice REQ limits by relay.
    Pages = 7,
}

impl FiniteLockRank {
    const COUNT: usize = 8;

    const fn from_index(index: usize) -> Self {
        match index {
            0 => Self::Cleanup,
            1 => Self::Requests,
            2 => Self::Slot,
            3 => Self::SharedPermit,
            4 => Self::QueueBudget,
            5 => Self::Verified,
            6 => Self::Leftovers,
            7 => Self::Pages,
            _ => unreachable!(),
        }
    }
}

thread_local! {
    static HELD: Cell<[u32; FiniteLockRank::COUNT]> = const { Cell::new([0; FiniteLockRank::COUNT]) };
}

fn check_order(rank: FiniteLockRank) {
    HELD.with(|held| {
        let counts = held.get();
        for (index, &count) in counts.iter().enumerate().skip(rank as usize) {
            if count > 0 {
                let held_rank = FiniteLockRank::from_index(index);
                panic!("lock order: cannot acquire {rank:?} while holding {held_rank:?}");
            }
        }
    });
}

struct Held {
    rank: FiniteLockRank,
    // Guards are `!Send`; keep `Held` `!Send` so `Drop` always decrements the
    // same thread's `HELD` slot that `enter` incremented.
    _not_send: PhantomData<*const ()>,
}

impl Held {
    fn enter(rank: FiniteLockRank) -> Self {
        HELD.with(|held| {
            let mut counts = held.get();
            counts[rank as usize] = counts[rank as usize]
                .checked_add(1)
                .expect("finite_req lock rank hold count overflow");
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

/// A `std::sync::Mutex` tagged with its [`FiniteLockRank`].
pub(crate) struct OrderedMutex<T> {
    rank: FiniteLockRank,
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
    pub(crate) const fn new(rank: FiniteLockRank, value: T) -> Self {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strictly_increasing_ranks_succeed_and_release_cleanly() {
        let cleanup = OrderedMutex::new(FiniteLockRank::Cleanup, 1);
        let requests = OrderedMutex::new(FiniteLockRank::Requests, 2);
        let slot = OrderedMutex::new(FiniteLockRank::Slot, 3);
        {
            let g1 = cleanup.lock();
            let g2 = requests.lock();
            let g3 = slot.lock();
            assert_eq!(*g1 + *g2 + *g3, 6);
        }
        // Once released, acquiring lower ranks again succeeds.
        let _g = cleanup.lock();
    }

    #[test]
    #[should_panic(expected = "lock order: cannot acquire Requests while holding Slot")]
    fn acquiring_lower_rank_while_holding_higher_panics() {
        let requests = OrderedMutex::new(FiniteLockRank::Requests, ());
        let slot = OrderedMutex::new(FiniteLockRank::Slot, ());
        let _slot = slot.lock();
        let _requests = requests.lock();
    }

    #[test]
    #[should_panic(expected = "lock order: cannot acquire Slot while holding Slot")]
    fn same_rank_reentry_panics() {
        let a = OrderedMutex::new(FiniteLockRank::Slot, ());
        let b = OrderedMutex::new(FiniteLockRank::Slot, ());
        let _a = a.lock();
        let _b = b.lock();
    }

    #[test]
    fn unwind_clears_held_ranks_so_subsequent_acquisitions_work() {
        let cleanup = OrderedMutex::new(FiniteLockRank::Cleanup, ());
        let slot = OrderedMutex::new(FiniteLockRank::Slot, ());
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _slot = slot.lock();
            let _cleanup = cleanup.lock();
        }));
        assert!(caught.is_err());
        // After unwinding, the thread holds no ranks and may lock normally.
        let _cleanup = cleanup.lock();
        let _slot = slot.lock();
    }
}

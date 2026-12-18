//! The attempts a runner began and has not settled (mdk#2660 phase 4, PR 5a).
//!
//! Beginning a required quantum charges one attempt to the account's rolling
//! hour; its settle refunds it or keeps it, with the relay's verdict. A
//! runner stopped between the two never sends its settle, so its owner
//! refunds what is left as `Unanswered` once the runner can send no more
//! turns ([`OpenAttempts::refund`]): the charge goes back and the relay gets
//! no verdict. A settle whose write fails stays open, so a stop refunds it
//! too. Outside a stop, the unit's next begin replaces that attempt and its
//! charge ages out of the hour.
//!
//! The refund needs storage still open. A full shutdown
//! (`shutdown_and_close`) refunds when storage is still open as the runner
//! stops; otherwise the charge ages out within the hour. A process crash
//! refunds nothing: that charge is what caps a reply that crashes the
//! process.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use cgka_traits::storage::StorageResult;
use storage_sqlite::{RecoveryUnitOutcome, RecoveryUnitPolicy, SqliteAppStorage};

use super::{TARGET, UnitKey, log_failure};

/// Which settle an open attempt owes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AttemptKind {
    /// A debt quantum (`settle_recovery_unit`).
    Debt,
    /// A re-check quantum (`settle_recovery_recheck`).
    Recheck,
}

/// One runner's open attempts, shared with its owner. Its begin and settle
/// turns keep it in the same worker turn as the charge and the settle, so it
/// matches the ledger as of the last turn its owner served.
#[derive(Clone, Default)]
pub(crate) struct OpenAttempts(Arc<Mutex<BTreeMap<UnitKey, AttemptKind>>>);

impl OpenAttempts {
    fn lock(&self) -> MutexGuard<'_, BTreeMap<UnitKey, AttemptKind>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A begin turn charged an attempt on `key`.
    pub(super) fn begun(&self, key: &UnitKey, kind: AttemptKind) {
        self.lock().insert(key.clone(), kind);
    }

    /// `key`'s settle committed: its outcome, not a refund, decides the
    /// charge. A settle that fails leaves `key` open, and a refund of an
    /// attempt that did settle changes nothing.
    pub(super) fn settled(&self, key: &UnitKey) {
        self.lock().remove(key);
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }

    pub(super) fn contains(&self, key: &UnitKey) -> bool {
        self.lock().contains_key(key)
    }

    /// Settle one open attempt in storage as `Unanswered` without removing
    /// `key` from memory yet. Returns `Ok(true)` when `key` was open and the
    /// storage write succeeded so the caller can call [`Self::settled`] once
    /// any enclosing transaction commits.
    pub(super) fn refund_one_storage(
        &self,
        key: &UnitKey,
        app: &SqliteAppStorage,
        policy: &RecoveryUnitPolicy,
        now: u64,
    ) -> StorageResult<bool> {
        let Some(kind) = self.lock().get(key).copied() else {
            return Ok(false);
        };
        let outcome = RecoveryUnitOutcome::Unanswered;
        match kind {
            AttemptKind::Debt => app
                .settle_recovery_unit(&key.route, &key.relay, outcome, policy, now)
                .map(drop)?,
            AttemptKind::Recheck => {
                app.settle_recovery_recheck(&key.route, &key.relay, outcome, policy, now)?;
            }
        }
        Ok(true)
    }

    /// Settle one open attempt as `Unanswered` after a post-begin failure
    /// prevented the quantum from running. Removes `key` only once storage
    /// commits the refund so a failed refund stays tracked for stop cleanup.
    pub(super) fn refund_one(
        &self,
        key: &UnitKey,
        app: &SqliteAppStorage,
        policy: &RecoveryUnitPolicy,
        now: u64,
    ) {
        match self.refund_one_storage(key, app, policy, now) {
            Ok(true) => {
                self.lock().remove(key);
            }
            Ok(false) => {}
            Err(error) => {
                log_failure("refund_open_attempt", error);
            }
        }
    }

    /// Settle every attempt still open as `Unanswered`: refund its charge and
    /// give its relay no verdict. A storage write, no waiting. Call it only
    /// once the runner can send no more turns.
    pub(crate) fn refund(&self, app: &SqliteAppStorage, policy: &RecoveryUnitPolicy, now: u64) {
        let open = std::mem::take(&mut *self.lock());
        if open.is_empty() {
            return;
        }
        let count = open.len();
        let failed = match app.with_transaction(|| {
            let mut failed = 0_usize;
            for (key, kind) in &open {
                let outcome = RecoveryUnitOutcome::Unanswered;
                let refunded = app.with_savepoint(|| match kind {
                    AttemptKind::Debt => app
                        .settle_recovery_unit(&key.route, &key.relay, outcome, policy, now)
                        .map(drop),
                    AttemptKind::Recheck => {
                        app.settle_recovery_recheck(&key.route, &key.relay, outcome, policy, now)
                    }
                });
                if let Err(error) = refunded {
                    failed += 1;
                    log_failure("refund_open_attempt", error);
                }
            }
            Ok::<usize, cgka_traits::storage::StorageError>(failed)
        }) {
            Ok(failed) => failed,
            Err(error) => {
                log_failure("refund_open_attempt", error);
                let mut guard = self.lock();
                for (key, kind) in open {
                    guard.entry(key).or_insert(kind);
                }
                count
            }
        };
        tracing::debug!(
            target: TARGET,
            method = "refund_open_attempts",
            refunded = count - failed,
            failed,
            "recovery runner stopped with attempts open; refunded them"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use storage_sqlite::{SqliteAccountStorage, TransportReconciliationRoute};

    #[test]
    fn refund_one_clears_open_attempt_and_restores_budget_or_keeps_key_on_error() {
        let storage = SqliteAccountStorage::in_memory().unwrap();
        let app = storage.app_storage();
        let policy = super::super::RecoveryRunnerPolicy::default().unit;
        let now = 1_750_000_000;
        let route = TransportReconciliationRoute::Inbox;
        let relay = "wss://relay.example".to_owned();

        let open = OpenAttempts::default();
        let debt_key = UnitKey {
            route: route.clone(),
            relay: relay.clone(),
        };

        // Debt attempt: refund_one settles as Unanswered, restores rolling-hour budget, and removes key.
        app.begin_recovery_unit_attempt(&route, &relay, None, now)
            .unwrap();
        open.begun(&debt_key, AttemptKind::Debt);
        assert_eq!(app.recovery_account_usage(now).unwrap().attempts, 1);
        assert!(open.contains(&debt_key));

        open.refund_one(&debt_key, &app, &policy, now);
        assert_eq!(app.recovery_account_usage(now).unwrap().attempts, 0);
        assert!(!open.contains(&debt_key));

        // Recheck attempt: refund_one also settles as Unanswered and removes key.
        app.begin_recovery_unit_attempt(&route, &relay, None, now)
            .unwrap();
        open.begun(&debt_key, AttemptKind::Recheck);
        assert_eq!(app.recovery_account_usage(now).unwrap().attempts, 1);

        open.refund_one(&debt_key, &app, &policy, now);
        assert_eq!(app.recovery_account_usage(now).unwrap().attempts, 0);
        assert!(!open.contains(&debt_key));

        // Failed refund (invalid empty relay rejected by storage) leaves key tracked for stop cleanup.
        let invalid_key = UnitKey {
            route,
            relay: String::new(),
        };
        open.begun(&invalid_key, AttemptKind::Debt);
        open.refund_one(&invalid_key, &app, &policy, now);
        assert!(
            open.contains(&invalid_key),
            "failed refund must leave key tracked in OpenAttempts for stop-time cleanup"
        );
    }
}

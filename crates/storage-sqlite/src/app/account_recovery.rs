//! Account-private recovery demand, loss evidence, and parked epoch-gap notices.
//!
//! Gen-2 tables (`account_recovery_obligations`, `account_recovery_scopes`,
//! `account_recovery_state`, `account_recovery_comparison`,
//! `account_recovery_conversion`, `account_recovery_conversion_counts`) were
//! dropped in migration 0233. Epoch gaps live natively in
//! `account_recovery_epoch_gaps`, while `loss.rs` owns monotonic delivery-loss
//! evidence and its handoff into the Gen-3 coverage ledger.
mod demand;
pub use demand::{
    RecoveryCause, RecoveryDemand, RecoveryDemandTicket, RecoveryEligibility, RecoveryPredicate,
};
mod loss;
mod notice;
#[cfg(test)]
pub(crate) use loss::import_loss_for_test;
pub use loss::{
    MAX_LOSS_ROUTES, RecoveryConvertedLoss, RecoveryLossCause, RecoveryLossImportInput,
    RecoveryLossImportRoute, RecoveryLossReach, RecoveryLossSnapshot, RecoveryLossWatermark,
};
pub use notice::ParkedRecoveryObligation;

#[cfg(test)]
use crate::SqliteAccountStorage;
use crate::base::connection::CachedSql;
use crate::{SqliteResultExt, i64_to_u64};
use cgka_traits::storage::{StorageError, StorageResult};
use rusqlite::{Connection, OptionalExtension, params};

fn sqlite_integer(value: u64) -> StorageResult<i64> {
    i64::try_from(value)
        .map_err(|_| StorageError::Serialization("recovery value outside supported range".into()))
}

/// Delete rows from `transport_reconciliation_items` matching an internal SQL
/// predicate. Callers must already own the surrounding transaction.
pub(crate) fn delete_inventory_tx(
    conn: &Connection,
    predicate: &str,
    parameters: &[&dyn rusqlite::ToSql],
) -> StorageResult<usize> {
    conn.execute_cached(
        &format!("DELETE FROM transport_reconciliation_items WHERE {predicate}"),
        parameters,
    )
    .storage()
}

/// Merges one charge into a generation's `created_at` bound: a running
/// minimum while every charge is known, and unknown for good once one is not.
/// SQLite evaluates each assignment against the row before the update.
pub(crate) const LOSS_BOUND_MERGE: &str = "
    bound_state = CASE WHEN bound_state = 1 AND excluded.bound_state = 1 THEN 1 ELSE 2 END,
    bound_seconds = CASE WHEN bound_state = 1 AND excluded.bound_state = 1
        THEN MIN(bound_seconds, excluded.bound_seconds) END";

pub(crate) fn loss_bound_values(
    earliest_created_at: Option<u64>,
) -> StorageResult<(i64, Option<i64>)> {
    Ok(match earliest_created_at {
        Some(seconds) => (1, Some(sqlite_integer(seconds)?)),
        None => (2, None),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> SqliteAccountStorage {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store
            .app_storage()
            .ensure_account_projection("alice")
            .unwrap();
        store
    }

    /// Panics unless `result` failed with a backend error containing `text`,
    /// such as an injected trigger's message.
    #[track_caller]
    pub(super) fn assert_backend<T>(result: StorageResult<T>, text: &str) {
        match result.map(|_| ()) {
            Err(StorageError::Backend(message)) if message.contains(text) => {}
            other => panic!("expected a backend error containing {text:?}, got {other:?}"),
        }
    }

    /// Every Gen-3 epoch gap's (stalled_epoch, retired, exhausted, revision), in group order.
    fn epoch_gaps(store: &SqliteAccountStorage) -> Vec<(i64, i64, i64, i64)> {
        store
            .lock()
            .unwrap()
            .prepare(
                "SELECT stalled_epoch, retired, exhausted, revision
                 FROM account_recovery_epoch_gaps ORDER BY group_id",
            )
            .unwrap()
            .query_map([], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    #[test]
    fn duplicate_and_stale_epoch_observations_preserve_quiescence() {
        let store = fixture();
        let app = store.app_storage();
        store
            .lock()
            .unwrap()
            .execute_batch("INSERT INTO cgka_groups(id, epoch, record) VALUES (x'01', 7, x'00')")
            .unwrap();
        let arm = |epoch| {
            app.arm_epoch_backfill_intents(&[crate::StoredEpochBackfillIntent {
                group_id_hex: "01".into(),
                stalled_epoch: epoch,
            }])
            .unwrap()
        };
        arm(7);
        let before = epoch_gaps(&store);
        arm(7);
        arm(6);
        assert_eq!(epoch_gaps(&store), before, "nothing new to recover");
        arm(8);
        let (stalled_epoch, retired, exhausted, revision) = epoch_gaps(&store)[0];
        assert_eq!((stalled_epoch, retired, exhausted), (8, 0, 0));
        assert!(revision > before[0].3, "a higher epoch rearms");
        store
            .lock()
            .unwrap()
            .execute_batch("UPDATE account_recovery_epoch_gaps SET retired = 1, exhausted = 1")
            .unwrap();
        arm(8);
        assert_eq!(epoch_gaps(&store)[0].1, 1, "the same epoch reopens nothing");
    }

    #[test]
    fn same_epoch_release_rearms_its_gap_and_rolls_back_as_one_unit() {
        let store = fixture();
        let app = store.app_storage();
        store
            .lock()
            .unwrap()
            .execute_batch("INSERT INTO cgka_groups(id, epoch, record) VALUES (x'01', 7, x'00')")
            .unwrap();
        app.arm_epoch_backfill_intents(&[crate::StoredEpochBackfillIntent {
            group_id_hex: "01".into(),
            stalled_epoch: 7,
        }])
        .unwrap();
        let before = epoch_gaps(&store);
        store
            .lock()
            .unwrap()
            .execute_batch(
                "INSERT INTO cgka_released_transport_receipts(id,group_id,epoch) VALUES (x'02', x'01', 7);
             CREATE TRIGGER fail_release_ack BEFORE DELETE ON cgka_released_transport_receipts
             BEGIN SELECT RAISE(ABORT, 'injected'); END;",
            )
            .unwrap();
        assert_backend(store.consume_released_transport_receipts(), "injected");
        assert_eq!(epoch_gaps(&store), before);
        store
            .lock()
            .unwrap()
            .execute_batch("DROP TRIGGER fail_release_ack")
            .unwrap();
        assert_eq!(
            store.consume_released_transport_receipts().unwrap().len(),
            1
        );
        let after = epoch_gaps(&store);
        assert_eq!(after[0].3, before[0].3 + 1, "the release rearms the gap");
        assert!(
            store
                .consume_released_transport_receipts()
                .unwrap()
                .is_empty()
        );
        assert_eq!(epoch_gaps(&store), after);
    }
}

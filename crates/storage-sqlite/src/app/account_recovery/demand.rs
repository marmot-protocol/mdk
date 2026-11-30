//! Gen-3 recovery demand types, pending-demand projection, and terminal-group
//! retirement over `account_recovery_epoch_gaps`.
use super::*;
#[cfg(test)]
use crate::SqliteAccountStorage;
use crate::SqliteAppStorage;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i64)]
pub enum RecoveryPredicate {
    AllEndpoints = 0,
    RetainedKnownEvent = 1,
    MaintenanceBoundary = 2,
    ReplayAdmission = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i64)]
pub enum RecoveryCause {
    QueueLoss = 0,
    EpochGap = 1,
    Maintenance = 2,
    ExplicitHistory = 3,
    KnownEvent = 4,
    IncrementalHistory = 5,
    NotificationLoss = 6,
    SubscriptionReplay = 7,
}

/// A pending demand's eligibility (`Ready` while automatic visits continue,
/// `NeedsDeepRepair` once parked).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i64)]
pub enum RecoveryEligibility {
    Ready = 0,
    Retry = 1,
    WaitingCapacity = 2,
    WaitingCapability = 3,
    NeedsDeepRepair = 4,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RecoveryDemandTicket {
    pub id: [u8; 16],
    pub revision: u64,
}

/// Durable demand inspection; none of these identities belong in telemetry.
pub struct RecoveryDemand {
    pub ticket: RecoveryDemandTicket,
    pub cause: RecoveryCause,
    pub predicate: RecoveryPredicate,
    pub eligibility: RecoveryEligibility,
    pub group_id: Option<Vec<u8>>,
    pub stalled_epoch: Option<u64>,
    pub marker_token: Option<u64>,
    pub known_event_id: Option<[u8; 32]>,
    pub requested_at_ms: u64,
    /// A live explicit caller owns transient foreground urgency.
    pub caller_waiting: bool,
}

impl SqliteAppStorage {
    /// Retire group-scoped recovery only after the account owner observes a
    /// terminal group. Account-wide loss evidence survives.
    pub fn retire_terminal_group_recovery(
        &self,
        group: &cgka_traits::GroupId,
    ) -> StorageResult<bool> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let gaps_deleted = crate::app::recovery_epoch_gap::delete_group_epoch_gaps_tx(
                &conn,
                group.as_slice(),
            )?;
            Ok(gaps_deleted > 0)
        })
    }

    /// Return the earliest deferred-row arrival epoch that still counts as
    /// stall evidence when handing off an active `EpochGap` at
    /// `(group_id, stalled_epoch)`.
    ///
    /// Returns `Ok(None)` when the gap is absent, parked (`exhausted = 1`), or
    /// retired (`retired = 1`), so only brand-new undecryptable rows at the new
    /// tip epoch can re-arm.
    pub fn active_epoch_gap_evidence_floor(
        &self,
        group_id: &[u8],
        stalled_epoch: u64,
    ) -> StorageResult<Option<u64>> {
        let floor: Option<i64> = self
            .lock()?
            .query_row_cached(
                "SELECT evidence_floor_epoch
                 FROM account_recovery_epoch_gaps
                 WHERE group_id = ?1 AND stalled_epoch = ?2
                   AND retired = 0 AND exhausted = 0",
                params![group_id, crate::base::codec::u64_to_i64(stalled_epoch)?],
                |row| row.get(0),
            )
            .optional()
            .storage()?;
        floor.map(i64_to_u64).transpose()
    }

    pub fn pending_recovery_demands(&self) -> StorageResult<Vec<RecoveryDemand>> {
        let conn = self.lock()?;
        let mut demands = crate::app::recovery_epoch_gap::pending_epoch_gap_demands_tx(&conn)?;
        demands.sort_by_key(|demand| demand.ticket.id);
        Ok(demands)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RecoveryLossCause;
    use crate::app::account_recovery::tests::assert_backend;
    use crate::base::test_support::{gid, sample_group};

    fn group_gap_count(store: &SqliteAccountStorage) -> i64 {
        store
            .lock()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM account_recovery_epoch_gaps WHERE group_id=?1",
                [gid(1).as_slice()],
                |row| row.get(0),
            )
            .unwrap()
    }

    #[test]
    fn terminal_retirement_failure_preserves_all_group_debt_and_independent_loss() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();
        let group = gid(1);
        app.ensure_account_projection("alice").unwrap();
        store.put_group(&sample_group(group.clone(), 1, 2)).unwrap();
        app.arm_epoch_backfill_intents(&[crate::StoredEpochBackfillIntent {
            group_id_hex: hex::encode(group.as_slice()),
            stalled_epoch: 1,
        }])
        .unwrap();
        app.record_account_recovery_loss("alice", RecoveryLossCause::Queue, 55, 1, 1)
            .unwrap();
        let loss = app
            .recovery_loss_snapshot("alice", RecoveryLossCause::Queue)
            .unwrap();
        assert_eq!(group_gap_count(&store), 1);

        store
            .lock()
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER fail_terminal_retire BEFORE DELETE ON account_recovery_epoch_gaps
                 BEGIN SELECT RAISE(ABORT, 'injected terminal retire failure'); END;",
            )
            .unwrap();
        assert_backend(
            app.retire_terminal_group_recovery(&group),
            "injected terminal retire failure",
        );
        assert_eq!(group_gap_count(&store), 1);
        store
            .lock()
            .unwrap()
            .execute_batch("DROP TRIGGER fail_terminal_retire")
            .unwrap();

        assert!(app.retire_terminal_group_recovery(&group).unwrap());
        assert_eq!(group_gap_count(&store), 0);
        assert!(
            app.recovery_loss_snapshot("alice", RecoveryLossCause::Queue)
                .unwrap()
                == loss
        );
        assert!(!app.retire_terminal_group_recovery(&group).unwrap());
    }

    #[test]
    fn active_epoch_gap_evidence_floor_preserves_active_and_resets_after_park() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();
        let group = gid(2);
        app.ensure_account_projection("alice").unwrap();
        store.put_group(&sample_group(group.clone(), 5, 0)).unwrap();

        let arm = |epoch| {
            app.arm_epoch_backfill_intents(&[crate::StoredEpochBackfillIntent {
                group_id_hex: hex::encode(group.as_slice()),
                stalled_epoch: epoch,
            }])
            .unwrap();
        };

        // Initial arm sets evidence_floor_epoch = stalled_epoch.
        arm(2);
        assert_eq!(
            app.active_epoch_gap_evidence_floor(group.as_slice(), 2)
                .unwrap(),
            Some(2)
        );
        // Active handoff preserves the original floor across newer stalled epochs.
        arm(3);
        assert_eq!(
            app.active_epoch_gap_evidence_floor(group.as_slice(), 3)
                .unwrap(),
            Some(2)
        );

        // Parking the gap makes the active-floor lookup return None.
        store
            .lock()
            .unwrap()
            .execute(
                "UPDATE account_recovery_epoch_gaps SET exhausted = 1, parked_at_ms = 1000 WHERE group_id = ?1",
                [group.as_slice()],
            )
            .unwrap();
        assert_eq!(
            app.active_epoch_gap_evidence_floor(group.as_slice(), 3)
                .unwrap(),
            None
        );

        // Explicit unpark resets the floor to stalled_epoch instead of keeping the old floor.
        app.rearm_all_recovery_units().unwrap();
        assert_eq!(
            app.active_epoch_gap_evidence_floor(group.as_slice(), 3)
                .unwrap(),
            Some(3)
        );

        // Parking again and re-arming at a higher epoch resets the floor to the new epoch.
        store
            .lock()
            .unwrap()
            .execute(
                "UPDATE account_recovery_epoch_gaps SET exhausted = 1, parked_at_ms = 2000 WHERE group_id = ?1",
                [group.as_slice()],
            )
            .unwrap();
        arm(5);
        assert_eq!(
            app.active_epoch_gap_evidence_floor(group.as_slice(), 5)
                .unwrap(),
            Some(5)
        );
    }
}

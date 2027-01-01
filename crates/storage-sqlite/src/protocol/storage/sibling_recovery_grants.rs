use crate::base::connection::CachedSql;
use crate::{SqliteAccountStorage, SqliteResultExt, deserialize, serialize};
use cgka_traits::sibling_recovery::ActiveSiblingRecoveryGrant;
use cgka_traits::storage::{SiblingRecoveryGrantStorage, StorageResult};
use cgka_traits::types::GroupId;
use rusqlite::params;

impl SiblingRecoveryGrantStorage for SqliteAccountStorage {
    fn put_active_sibling_recovery_grant(
        &self,
        grant: &ActiveSiblingRecoveryGrant,
    ) -> StorageResult<()> {
        let serialized = serialize(grant)?;
        self.lock()?
            .execute_cached(
                "INSERT OR REPLACE INTO cgka_sibling_recovery_grants (group_id, record)
                 VALUES (?1, ?2)",
                params![grant.group_id.as_slice(), serialized],
            )
            .storage()?;
        Ok(())
    }

    fn active_sibling_recovery_grant(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Option<ActiveSiblingRecoveryGrant>> {
        let conn = self.lock()?;
        super::read_record(
            &conn,
            "SELECT record FROM cgka_sibling_recovery_grants WHERE group_id = ?1",
            params![group_id.as_slice()],
            deserialize,
        )
    }

    fn list_active_sibling_recovery_grants(
        &self,
    ) -> StorageResult<Vec<ActiveSiblingRecoveryGrant>> {
        self.list_records(
            "SELECT record FROM cgka_sibling_recovery_grants ORDER BY rowid",
            [],
            deserialize,
        )
    }

    fn delete_active_sibling_recovery_grant(&self, group_id: &GroupId) -> StorageResult<()> {
        self.lock()?
            .execute_cached(
                "DELETE FROM cgka_sibling_recovery_grants WHERE group_id = ?1",
                params![group_id.as_slice()],
            )
            .storage()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::base::test_support::{gid, sample_group};
    use cgka_traits::sibling_recovery::RetainedSiblingRecoveryPair;
    use cgka_traits::storage::MessageStorage;
    use cgka_traits::types::EpochId;

    fn sample_grant(group_id: GroupId) -> ActiveSiblingRecoveryGrant {
        ActiveSiblingRecoveryGrant {
            group_id,
            request_id: [0x11; 32],
            requester_slot: [0x22; 32],
            coordinator_slot: [0x33; 32],
            coordinator_key_hash: [0x44; 32],
            old_device_key_hash: [0x55; 32],
            key_package_ref: vec![0x66; 32],
            probe_epoch: Some(EpochId(4)),
            probe_local_state_token: [0x77; 32],
            probe_unrecoverable: false,
            grant_expires_at: 2_000,
            kp_not_after: 90_000,
            retained_signer: true,
            offer_corroborated: true,
            user_confirmed: false,
            cancelled: false,
            covered_by_active_commit: false,
            covered_by_retained_pair: false,
            matching_welcome_observed: false,
            baseline_intact: true,
            retained_superseded_pairs: vec![RetainedSiblingRecoveryPair {
                coordinator_key_hash: [0x88; 32],
                key_package_ref: vec![0x99; 32],
            }],
        }
    }

    #[test]
    fn active_sibling_recovery_grant_round_trips_and_survives_snapshot_rollback() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let group_id = gid(1);
        store
            .put_group(&sample_group(group_id.clone(), 4, 0))
            .unwrap();
        store
            .create_group_snapshot(&group_id, "before-grant")
            .unwrap();

        let grant = sample_grant(group_id.clone());
        store.put_active_sibling_recovery_grant(&grant).unwrap();
        assert_eq!(
            store.active_sibling_recovery_grant(&group_id).unwrap(),
            Some(grant.clone())
        );
        assert_eq!(
            store.list_active_sibling_recovery_grants().unwrap(),
            vec![grant.clone()]
        );

        // Snapshot rollback must not erase the active grant or its carried-forward pairs.
        store
            .rollback_group_to_snapshot(&group_id, "before-grant")
            .unwrap();
        assert_eq!(
            store.active_sibling_recovery_grant(&group_id).unwrap(),
            Some(grant)
        );

        store
            .delete_active_sibling_recovery_grant(&group_id)
            .unwrap();
        assert_eq!(
            store.active_sibling_recovery_grant(&group_id).unwrap(),
            None
        );
    }
}

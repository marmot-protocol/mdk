use crate::base::connection::CachedSql;
use crate::{SqliteAccountStorage, SqliteResultExt, deserialize, serialize};
use cgka_traits::storage::{DeferredPeelGeneration, DeferredPeelGenerationStorage, StorageResult};
use cgka_traits::types::GroupId;
use rusqlite::params;

impl DeferredPeelGenerationStorage for SqliteAccountStorage {
    fn deferred_peel_generation(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Option<DeferredPeelGeneration>> {
        super::read_record(
            &*self.lock()?,
            "SELECT record FROM cgka_deferred_peel_generations WHERE group_id = ?1",
            params![group_id.as_slice()],
            deserialize,
        )
    }

    fn put_deferred_peel_generation(
        &self,
        generation: &DeferredPeelGeneration,
    ) -> StorageResult<()> {
        let record = serialize(generation)?;
        self.lock()?
            .execute_cached(
                "INSERT INTO cgka_deferred_peel_generations (group_id, record)
                 VALUES (?1, ?2)
                 ON CONFLICT(group_id) DO UPDATE SET record = excluded.record",
                params![generation.group_id.as_slice(), record],
            )
            .storage()?;
        Ok(())
    }

    fn delete_deferred_peel_generation(&self, group_id: &GroupId) -> StorageResult<()> {
        self.lock()?
            .execute_cached(
                "DELETE FROM cgka_deferred_peel_generations WHERE group_id = ?1",
                params![group_id.as_slice()],
            )
            .storage()?;
        Ok(())
    }

    fn delete_deferred_peel_generation_if_tail_empty(
        &self,
        group_id: &GroupId,
        expected_generation: Option<(u64, u64)>,
        after_cursor: Option<(u64, u64)>,
    ) -> StorageResult<bool> {
        let (after_epoch_i64, after_order_i64) = match after_cursor {
            Some((epoch, order)) => (
                crate::u64_to_i64(epoch)?,
                i64::try_from(order).unwrap_or(i64::MAX),
            ),
            None => (-1, 0),
        };
        let state_i64 =
            crate::message_state_to_i64(cgka_traits::message::MessageState::PeelDeferred);
        self.connection.with_transaction(|| {
            if let Some((expected_foreign, expected_overwrite)) = expected_generation {
                let current_foreign = self.openmls_data_version()?;
                let current_overwrite = self
                    .deferred_peel_overwrite_gen
                    .load(std::sync::atomic::Ordering::Relaxed);
                if current_foreign != expected_foreign || current_overwrite != expected_overwrite {
                    return Ok(false);
                }
            }
            let conn = self.lock()?;
            let has_tail: bool = conn
                .query_row_cached(
                    "SELECT EXISTS(
                        SELECT 1 FROM cgka_messages
                        WHERE group_id = ?1 AND state = ?2 AND (epoch, insert_order) > (?3, ?4)
                    )",
                    params![
                        group_id.as_slice(),
                        state_i64,
                        after_epoch_i64,
                        after_order_i64,
                    ],
                    |row| row.get(0),
                )
                .storage()?;
            if has_tail {
                return Ok(false);
            }
            conn.execute_cached(
                "DELETE FROM cgka_deferred_peel_generations WHERE group_id = ?1",
                params![group_id.as_slice()],
            )
            .storage()?;
            Ok(true)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::base::test_support::{gid, sample_group};
    use cgka_traits::storage::GroupStorage;

    #[test]
    fn deferred_peel_generation_round_trips_updates_and_cascades() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let group = sample_group(gid(1), 4, 0);
        store.put_group(&group).unwrap();

        let mut generation = DeferredPeelGeneration {
            group_id: group.id.clone(),
            context_fingerprint: [7; 32],
        };
        store.put_deferred_peel_generation(&generation).unwrap();
        assert_eq!(
            store.deferred_peel_generation(&group.id).unwrap(),
            Some(generation.clone())
        );

        generation.context_fingerprint = [8; 32];
        store.put_deferred_peel_generation(&generation).unwrap();
        assert_eq!(
            store.deferred_peel_generation(&group.id).unwrap(),
            Some(generation.clone())
        );

        let other = sample_group(gid(2), 4, 0);
        store.put_group(&other).unwrap();
        store
            .put_deferred_peel_generation(&DeferredPeelGeneration {
                group_id: other.id.clone(),
                context_fingerprint: [9; 32],
            })
            .unwrap();
        store.delete_deferred_peel_generation(&other.id).unwrap();
        assert_eq!(store.deferred_peel_generation(&other.id).unwrap(), None);
        assert_eq!(
            store.deferred_peel_generation(&group.id).unwrap(),
            Some(generation)
        );

        store.delete_group(&group.id).unwrap();
        assert_eq!(store.deferred_peel_generation(&group.id).unwrap(), None);
    }
}

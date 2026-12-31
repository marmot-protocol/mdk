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
        let after_cursor_i64 = match after_cursor {
            Some((epoch, order)) => Some((
                crate::u64_to_i64(epoch)?,
                i64::try_from(order).unwrap_or(i64::MAX),
            )),
            None => None,
        };
        let state_i64 =
            crate::message_state_to_i64(cgka_traits::message::MessageState::PeelDeferred);
        self.retry_write(|| {
            self.connection.with_transaction(|| {
                if let Some((expected_foreign, expected_overwrite)) = expected_generation {
                    let current_foreign = self.openmls_data_version()?;
                    let current_overwrite = self
                        .deferred_peel_overwrite_gen
                        .load(std::sync::atomic::Ordering::Relaxed);
                    if current_foreign != expected_foreign
                        || current_overwrite != expected_overwrite
                    {
                        return Ok(false);
                    }
                }
                let conn = self.lock()?;
                let has_tail: bool = match after_cursor_i64 {
                    None => conn
                        .query_row_cached(
                            "SELECT EXISTS(
                            SELECT 1 FROM cgka_messages
                            WHERE group_id = ?1 AND state = ?2
                        )",
                            params![group_id.as_slice(), state_i64],
                            |row| row.get(0),
                        )
                        .storage()?,
                    Some((after_epoch_i64, after_order_i64)) => {
                        // Split same-epoch and later-epoch seeks so SQLite uses
                        // `idx_cgka_messages_group_state_epoch (group_id=?, state=?, epoch=?, rowid>?)`
                        // instead of scanning the entire retained epoch prefix.
                        let has_same_epoch_tail: bool = conn
                            .query_row_cached(
                                "SELECT EXISTS(
                                SELECT 1 FROM cgka_messages
                                WHERE group_id = ?1
                                  AND state = ?2
                                  AND epoch = ?3
                                  AND insert_order > ?4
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
                        if has_same_epoch_tail {
                            true
                        } else {
                            conn.query_row_cached(
                                "SELECT EXISTS(
                                SELECT 1 FROM cgka_messages
                                WHERE group_id = ?1
                                  AND state = ?2
                                  AND epoch > ?3
                            )",
                                params![group_id.as_slice(), state_i64, after_epoch_i64],
                                |row| row.get(0),
                            )
                            .storage()?
                        }
                    }
                };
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

    #[test]
    fn delete_deferred_peel_generation_if_tail_empty_seeks_in_constant_steps_on_large_single_epoch()
    {
        use cgka_traits::message::{MessageRecord, MessageState};
        use cgka_traits::storage::MessageStorage;
        use cgka_traits::types::{EpochId, MessageId};

        fn measure_empty_tail_vm_steps(row_count: usize) -> i64 {
            let _guard = crate::base::query_work_test_support::QUERY_MEASUREMENT
                .lock()
                .unwrap();
            let store = SqliteAccountStorage::in_memory().unwrap();
            let group = sample_group(gid(7), 1, 0);
            store.put_group(&group).unwrap();
            for index in 0..row_count {
                let mut id_bytes = [0u8; 32];
                id_bytes[..8].copy_from_slice(&(index as u64).to_be_bytes());
                store
                    .put_message(&MessageRecord {
                        id: MessageId::new(id_bytes.to_vec()),
                        group_id: group.id.clone(),
                        epoch: EpochId(1),
                        payload: vec![1, 2, 3],
                        state: MessageState::PeelDeferred,
                        deferred_peel: None,
                    })
                    .unwrap();
            }
            let page = store
                .list_deferred_message_metadata_page(&group.id, None, row_count)
                .unwrap();
            let last_cursor = page.last().unwrap().0;
            let prev_cursor = page[page.len() - 2].0;

            store
                .put_deferred_peel_generation(&DeferredPeelGeneration {
                    group_id: group.id.clone(),
                    context_fingerprint: [0x11; 32],
                })
                .unwrap();
            assert!(
                !store
                    .delete_deferred_peel_generation_if_tail_empty(
                        &group.id,
                        None,
                        Some(prev_cursor),
                    )
                    .unwrap(),
                "same-epoch tail row must block generation deletion"
            );

            let (deleted, vm_steps) = crate::base::query_work_test_support::measure(&store, || {
                store
                    .delete_deferred_peel_generation_if_tail_empty(
                        &group.id,
                        None,
                        Some(last_cursor),
                    )
                    .unwrap()
            });
            assert!(deleted, "empty tail at end of epoch must delete generation");
            assert_eq!(store.deferred_peel_generation(&group.id).unwrap(), None);
            vm_steps
        }

        let steps_64 = measure_empty_tail_vm_steps(64);
        let steps_1024 = measure_empty_tail_vm_steps(1024);
        assert_eq!(
            steps_64, steps_1024,
            "empty-tail check must seek in O(1) VM steps regardless of single-epoch backlog size"
        );
    }
}

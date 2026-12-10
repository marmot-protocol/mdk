use crate::base::connection::CachedSql;
use crate::base::connection::retry_on_busy;
use crate::{SqliteAccountStorage, SqliteResultExt, deserialize, serialize};
use cgka_traits::maintenance::{
    DurableGroupEvolution, DurableTransportFanout, GroupMaintenanceState, KeyPackageLifecycleState,
    MaintenanceObligation, PeriodicMaintenancePolicy, TransportFanoutSchedule,
};
use cgka_traits::storage::{MaintenanceStorage, StorageError, StorageResult};
use cgka_traits::types::{GroupId, MessageId};
use rusqlite::{OptionalExtension, params};

impl MaintenanceStorage for SqliteAccountStorage {
    fn key_package_lifecycle(
        &self,
        ciphersuite: u16,
    ) -> StorageResult<Option<KeyPackageLifecycleState>> {
        self.lock()?
            .query_row_cached(
                "SELECT record FROM cgka_key_package_lifecycle WHERE ciphersuite = ?1",
                params![ciphersuite],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()
            .storage()?
            .map(|bytes| deserialize(&bytes))
            .transpose()
    }

    fn list_key_package_lifecycles(&self) -> StorageResult<Vec<(u16, KeyPackageLifecycleState)>> {
        let connection = self.lock()?;
        let mut statement = connection
            .prepare_cached(
                "SELECT ciphersuite, record FROM cgka_key_package_lifecycle ORDER BY ciphersuite",
            )
            .storage()?;
        let rows = statement
            .query_map([], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
            })
            .storage()?;
        let mut out = Vec::new();
        for row in rows {
            let (raw_suite, bytes) = row.storage()?;
            let suite = u16::try_from(raw_suite).map_err(|_| {
                StorageError::Serialization(format!(
                    "invalid ciphersuite id {raw_suite} in cgka_key_package_lifecycle"
                ))
            })?;
            out.push((suite, deserialize(&bytes)?));
        }
        Ok(out)
    }

    fn put_key_package_lifecycle(
        &self,
        ciphersuite: u16,
        state: &KeyPackageLifecycleState,
    ) -> StorageResult<()> {
        let serialized = serialize(state)?;
        write(self, || {
            self.lock()?
                .execute_cached(
                    "INSERT INTO cgka_key_package_lifecycle (ciphersuite, record)
                     VALUES (?1, ?2)
                     ON CONFLICT(ciphersuite) DO UPDATE SET record = excluded.record",
                    params![ciphersuite, serialized],
                )
                .storage()?;
            Ok(())
        })
    }

    fn group_maintenance(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Option<GroupMaintenanceState>> {
        read_group_record(self, "cgka_group_maintenance", group_id)
    }

    fn put_group_maintenance(&self, state: &GroupMaintenanceState) -> StorageResult<()> {
        write_group_record(self, "cgka_group_maintenance", &state.group_id, state)
    }

    fn delete_group_maintenance(&self, group_id: &GroupId) -> StorageResult<()> {
        delete_by_id(
            self,
            "cgka_group_maintenance",
            "group_id",
            group_id.as_slice(),
        )
    }

    fn list_reinit_guard_group_ids(&self, _group_ids: &[GroupId]) -> StorageResult<Vec<GroupId>> {
        let connection = self.lock()?;
        let mut statement = connection
            .prepare_cached(
                "SELECT group_id FROM cgka_group_maintenance
                 WHERE json_valid(CAST(record AS TEXT))
                   AND (json_type(CAST(record AS TEXT), '$.reinit_request') = 'object'
                        OR (json_type(CAST(record AS TEXT), '$.reinit_candidates') = 'array'
                            AND json_array_length(CAST(record AS TEXT), '$.reinit_candidates') > 0))",
            )
            .storage()?;
        let rows = statement
            .query_map([], |row| row.get::<_, Vec<u8>>(0))
            .storage()?;
        let mut out = Vec::new();
        for row in rows {
            out.push(GroupId::new(row.storage()?));
        }
        Ok(out)
    }

    fn put_maintenance_obligation(&self, record: &MaintenanceObligation) -> StorageResult<()> {
        write_ordered_record(
            self,
            "cgka_maintenance_obligations",
            &record.id,
            Some(&record.group_id),
            record,
        )
    }

    fn maintenance_obligation(
        &self,
        id: &MessageId,
    ) -> StorageResult<Option<MaintenanceObligation>> {
        read_id_record(self, "cgka_maintenance_obligations", id)
    }

    fn list_maintenance_obligations(&self) -> StorageResult<Vec<MaintenanceObligation>> {
        list_ordered_records(self, "cgka_maintenance_obligations")
    }

    fn list_maintenance_obligations_for_group(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Vec<MaintenanceObligation>> {
        list_ordered_records_for_group(self, "cgka_maintenance_obligations", group_id)
    }

    fn delete_maintenance_obligation(&self, id: &MessageId) -> StorageResult<()> {
        delete_by_id(self, "cgka_maintenance_obligations", "id", id.as_slice())
    }

    fn put_group_evolution(&self, record: &DurableGroupEvolution) -> StorageResult<()> {
        self.connection.with_savepoint(|| {
            if let Some(pending) = record.pending_ref {
                let connection = self.lock()?;
                crate::protocol::provider::raise_pending_ref(&connection, pending.as_u64())?;
            }
            write_ordered_record(
                self,
                "cgka_group_evolutions",
                &record.id,
                Some(&record.group_id),
                record,
            )
        })
    }

    fn group_evolution(&self, id: &MessageId) -> StorageResult<Option<DurableGroupEvolution>> {
        read_id_record(self, "cgka_group_evolutions", id)
    }

    fn list_group_evolutions(&self) -> StorageResult<Vec<DurableGroupEvolution>> {
        list_ordered_records(self, "cgka_group_evolutions")
    }

    fn list_group_evolutions_for_group(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Vec<DurableGroupEvolution>> {
        list_ordered_records_for_group(self, "cgka_group_evolutions", group_id)
    }

    fn delete_group_evolution(&self, id: &MessageId) -> StorageResult<()> {
        delete_by_id(self, "cgka_group_evolutions", "id", id.as_slice())
    }

    fn put_transport_fanout(&self, record: &DurableTransportFanout) -> StorageResult<()> {
        // The schedule column repeats the record without its exact event, so
        // `list_transport_fanout_schedules` never decodes retained payloads.
        let serialized = serialize(record)?;
        let schedule = serialize(&record.schedule())?;
        write(self, || {
            self.lock()?
                .execute_cached(
                    "INSERT INTO cgka_transport_fanout (id, group_id, insert_order, record, schedule)
                     VALUES (
                        ?1,
                        ?2,
                        (SELECT COALESCE(MAX(insert_order), 0) + 1 FROM cgka_transport_fanout),
                        ?3,
                        ?4
                     )
                     ON CONFLICT(id) DO UPDATE SET
                        group_id = excluded.group_id,
                        record = excluded.record,
                        schedule = excluded.schedule",
                    params![
                        record.id.as_slice(),
                        record.group_id.as_ref().map(GroupId::as_slice),
                        serialized,
                        schedule
                    ],
                )
                .storage()?;
            Ok(())
        })
    }

    fn transport_fanout(&self, id: &MessageId) -> StorageResult<Option<DurableTransportFanout>> {
        read_id_record(self, "cgka_transport_fanout", id)
    }

    fn transport_fanouts_by_ids(
        &self,
        ids: &[MessageId],
    ) -> StorageResult<std::collections::HashMap<MessageId, DurableTransportFanout>> {
        let mut records = std::collections::HashMap::with_capacity(ids.len());
        if ids.is_empty() {
            return Ok(records);
        }
        let conn = self.lock()?;
        for chunk in ids.chunks(500) {
            let placeholders = vec!["?"; chunk.len()].join(",");
            // Varying IN-list lengths must not evict cached hot queries.
            let mut statement = conn
                .prepare(&format!(
                    "SELECT id, record FROM cgka_transport_fanout WHERE id IN ({placeholders})"
                ))
                .storage()?;
            let rows = statement
                .query_map(
                    rusqlite::params_from_iter(chunk.iter().map(|id| id.as_slice())),
                    |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?)),
                )
                .storage()?;
            for row in rows {
                let (id, record) = row.storage()?;
                records.insert(MessageId::new(id), deserialize(&record)?);
            }
        }
        Ok(records)
    }

    fn list_transport_fanouts(&self) -> StorageResult<Vec<DurableTransportFanout>> {
        list_ordered_records(self, "cgka_transport_fanout")
    }

    fn list_group_transport_fanouts(&self) -> StorageResult<Vec<DurableTransportFanout>> {
        list_ordered_column(
            self,
            "SELECT record FROM cgka_transport_fanout
             WHERE group_id IS NOT NULL ORDER BY insert_order",
        )
    }

    fn list_transport_fanout_schedules(&self) -> StorageResult<Vec<TransportFanoutSchedule>> {
        list_ordered_column(
            self,
            "SELECT schedule FROM cgka_transport_fanout ORDER BY insert_order",
        )
    }

    fn delete_transport_fanout(&self, id: &MessageId) -> StorageResult<()> {
        delete_by_id(self, "cgka_transport_fanout", "id", id.as_slice())
    }

    fn periodic_maintenance_policy(&self) -> StorageResult<PeriodicMaintenancePolicy> {
        let value: i64 = self
            .lock()?
            .query_row_cached(
                "SELECT periodic_policy FROM cgka_maintenance_settings WHERE singleton = 1",
                [],
                |row| row.get(0),
            )
            .storage()?;
        match value {
            0 => Ok(PeriodicMaintenancePolicy::Disabled),
            1 => Ok(PeriodicMaintenancePolicy::EnabledForNewGroups),
            _ => Err(StorageError::Serialization(
                "invalid persisted periodic maintenance policy".into(),
            )),
        }
    }

    fn put_periodic_maintenance_policy(
        &self,
        policy: PeriodicMaintenancePolicy,
    ) -> StorageResult<()> {
        let value = match policy {
            PeriodicMaintenancePolicy::Disabled => 0_i64,
            PeriodicMaintenancePolicy::EnabledForNewGroups => 1_i64,
        };
        write(self, || {
            self.lock()?
                .execute_cached(
                    "UPDATE cgka_maintenance_settings
                     SET periodic_policy = ?1
                     WHERE singleton = 1",
                    params![value],
                )
                .storage()?;
            Ok(())
        })
    }
}

fn write<T>(store: &SqliteAccountStorage, op: impl Fn() -> StorageResult<T>) -> StorageResult<T> {
    if store.connection.is_current_thread_transaction_owner() {
        op()
    } else {
        retry_on_busy(op)
    }
}

impl SqliteAccountStorage {
    /// Whether any group owes post-join work: a post-join history fetch with
    /// no completion, or a post-join obligation still in catch-up or its EOSE
    /// timeout. One read over the stored records, so the account worker can
    /// check it without reading each group (mdk#2923).
    pub fn post_join_work_owed(&self) -> StorageResult<bool> {
        self.lock()?
            .query_row_cached(
                "SELECT EXISTS(
                     SELECT 1 FROM cgka_group_maintenance
                      WHERE json_type(CAST(record AS TEXT), '$.post_join_history') = 'object'
                        AND coalesce(json_type(CAST(record AS TEXT),
                                '$.post_join_history.completion'), 'null') = 'null')
                 OR EXISTS(
                     SELECT 1 FROM cgka_maintenance_obligations
                      WHERE json_extract(CAST(record AS TEXT), '$.trigger') = 'post_join'
                        AND json_extract(CAST(record AS TEXT), '$.phase')
                            IN ('catch_up', 'eose_timeout'))",
                [],
                |row| row.get(0),
            )
            .storage()
    }
}

fn read_group_record<T: serde::de::DeserializeOwned>(
    store: &SqliteAccountStorage,
    table: &str,
    group_id: &GroupId,
) -> StorageResult<Option<T>> {
    let sql = format!("SELECT record FROM {table} WHERE group_id = ?1");
    store
        .lock()?
        .query_row_cached(&sql, params![group_id.as_slice()], |row| {
            row.get::<_, Vec<u8>>(0)
        })
        .optional()
        .storage()?
        .map(|bytes| deserialize(&bytes))
        .transpose()
}

fn write_group_record<T: serde::Serialize>(
    store: &SqliteAccountStorage,
    table: &str,
    group_id: &GroupId,
    record: &T,
) -> StorageResult<()> {
    let serialized = serialize(record)?;
    let sql = format!(
        "INSERT INTO {table} (group_id, record) VALUES (?1, ?2)
         ON CONFLICT(group_id) DO UPDATE SET record = excluded.record"
    );
    write(store, || {
        store
            .lock()?
            .execute_cached(&sql, params![group_id.as_slice(), serialized])
            .storage()?;
        Ok(())
    })
}

fn write_ordered_record<T: serde::Serialize>(
    store: &SqliteAccountStorage,
    table: &str,
    id: &MessageId,
    group_id: Option<&GroupId>,
    record: &T,
) -> StorageResult<()> {
    let serialized = serialize(record)?;
    let sql = format!(
        "INSERT INTO {table} (id, group_id, insert_order, record)
         VALUES (
            ?1,
            ?2,
            (SELECT COALESCE(MAX(insert_order), 0) + 1 FROM {table}),
            ?3
         )
         ON CONFLICT(id) DO UPDATE SET
            group_id = excluded.group_id,
            record = excluded.record"
    );
    write(store, || {
        store
            .lock()?
            .execute_cached(
                &sql,
                params![id.as_slice(), group_id.map(GroupId::as_slice), serialized],
            )
            .storage()?;
        Ok(())
    })
}

fn read_id_record<T: serde::de::DeserializeOwned>(
    store: &SqliteAccountStorage,
    table: &str,
    id: &MessageId,
) -> StorageResult<Option<T>> {
    let sql = format!("SELECT record FROM {table} WHERE id = ?1");
    store
        .lock()?
        .query_row_cached(&sql, params![id.as_slice()], |row| row.get::<_, Vec<u8>>(0))
        .optional()
        .storage()?
        .map(|bytes| deserialize(&bytes))
        .transpose()
}

fn list_ordered_records<T: serde::de::DeserializeOwned>(
    store: &SqliteAccountStorage,
    table: &str,
) -> StorageResult<Vec<T>> {
    list_ordered_column(
        store,
        &format!("SELECT record FROM {table} ORDER BY insert_order"),
    )
}

/// Decode the one JSON column `sql` selects, row by row.
fn list_ordered_column<T: serde::de::DeserializeOwned>(
    store: &SqliteAccountStorage,
    sql: &str,
) -> StorageResult<Vec<T>> {
    let connection = store.lock()?;
    let mut statement = connection.prepare_cached(sql).storage()?;
    let records = statement
        .query_map([], |row| row.get::<_, Vec<u8>>(0))
        .storage()?
        .collect::<Result<Vec<_>, _>>()
        .storage()?;
    records.iter().map(|bytes| deserialize(bytes)).collect()
}

fn list_ordered_records_for_group<T: serde::de::DeserializeOwned>(
    store: &SqliteAccountStorage,
    table: &str,
    group_id: &GroupId,
) -> StorageResult<Vec<T>> {
    let sql = format!("SELECT record FROM {table} WHERE group_id = ?1 ORDER BY insert_order");
    let connection = store.lock()?;
    let mut statement = connection.prepare_cached(&sql).storage()?;
    let records = statement
        .query_map(params![group_id.as_slice()], |row| row.get::<_, Vec<u8>>(0))
        .storage()?
        .collect::<Result<Vec<_>, _>>()
        .storage()?;
    records.iter().map(|bytes| deserialize(bytes)).collect()
}

fn delete_by_id(
    store: &SqliteAccountStorage,
    table: &str,
    column: &str,
    id: &[u8],
) -> StorageResult<()> {
    let sql = format!("DELETE FROM {table} WHERE {column} = ?1");
    write(store, || {
        store.lock()?.execute_cached(&sql, params![id]).storage()?;
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::base::test_support::{gid, mid, sample_group};
    use cgka_traits::Timestamp;
    use cgka_traits::maintenance::{GroupMaintenanceState, MaintenancePhase, MaintenanceTrigger};
    use cgka_traits::storage::GroupStorage;

    fn obligation(id: MessageId) -> MaintenanceObligation {
        MaintenanceObligation {
            id,
            group_id: gid(1),
            trigger: MaintenanceTrigger::Manual,
            phase: MaintenancePhase::Quiet,
            created_at: Timestamp(10),
            operational_target_at: None,
            overdue: false,
            eose_deadline_at: None,
            grace_until: None,
            quiet_since: None,
            own_leaf_baseline_hash: None,
            sampled_jitter_ms: 0,
            not_before: None,
            attempt_count: 0,
            semantic_rearm_count: 0,
            last_failure_code: None,
        }
    }

    /// Post-join work is owed while a group's post-join history fetch has no
    /// completion, or its post-join obligation is in catch-up or its EOSE
    /// timeout, and not otherwise (mdk#2923).
    #[test]
    fn post_join_work_is_owed_only_while_a_fetch_or_catch_up_is_open() {
        use cgka_traits::maintenance::{
            PostJoinHistoryFetch, PostJoinHistoryFetchCompletion, PostJoinHistoryFetchOutcome,
        };
        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        assert!(!store.post_join_work_owed().unwrap());

        let mut state = GroupMaintenanceState {
            group_id: gid(1),
            enrolled_at: Some(Timestamp(10)),
            periodic_enrolled: true,
            last_own_leaf_rotation_at: None,
            next_periodic_rotation_at: None,
            leaf_refresh_due_at: None,
            post_join_history: None,
            reinit_request: None,
            reinit_candidates: Vec::new(),
            reinit_auto_upgrade: None,
        };
        store.put_group_maintenance(&state).unwrap();
        assert!(!store.post_join_work_owed().unwrap(), "no fetch");
        state.post_join_history = Some(PostJoinHistoryFetch::new(mid(9)));
        store.put_group_maintenance(&state).unwrap();
        assert!(store.post_join_work_owed().unwrap(), "an owed fetch");
        state.post_join_history = Some(PostJoinHistoryFetch {
            obligation_id: mid(9),
            deadline_at: Some(Timestamp(14)),
            completion: Some(PostJoinHistoryFetchCompletion {
                outcome: PostJoinHistoryFetchOutcome::Fetched,
                completed_at_ms: 15_000,
            }),
        });
        store.put_group_maintenance(&state).unwrap();
        assert!(!store.post_join_work_owed().unwrap(), "a completed fetch");

        let mut job = MaintenanceObligation {
            trigger: MaintenanceTrigger::PostJoin,
            phase: MaintenancePhase::CatchUp,
            ..obligation(mid(9))
        };
        store.put_maintenance_obligation(&job).unwrap();
        assert!(store.post_join_work_owed().unwrap(), "catch-up");
        job.phase = MaintenancePhase::EoseTimeout;
        store.put_maintenance_obligation(&job).unwrap();
        assert!(store.post_join_work_owed().unwrap(), "EOSE timeout");
        job.phase = MaintenancePhase::Grace;
        store.put_maintenance_obligation(&job).unwrap();
        assert!(!store.post_join_work_owed().unwrap(), "grace");
        job.trigger = MaintenanceTrigger::Periodic;
        job.phase = MaintenancePhase::CatchUp;
        store.put_maintenance_obligation(&job).unwrap();
        assert!(!store.post_join_work_owed().unwrap(), "not post-join");
    }

    /// The KeyPackage lifecycle is one row that a write replaces; a record
    /// rewritten under its id keeps its place in the listing; a delete removes
    /// that record alone.
    #[test]
    fn maintenance_records_update_in_place_and_delete_one_at_a_time() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        store.put_group(&sample_group(gid(2), 0, 0)).unwrap();

        assert_eq!(
            store
                .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)
                .unwrap(),
            None
        );
        let mut lifecycle = KeyPackageLifecycleState::slot_only("slot".into());
        store
            .put_key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID, &lifecycle)
            .unwrap();
        lifecycle.upgrade_rotation_recorded = true;
        store
            .put_key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID, &lifecycle)
            .unwrap();
        assert_eq!(
            store
                .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)
                .unwrap(),
            Some(lifecycle.clone())
        );

        let mut pq_lifecycle = KeyPackageLifecycleState::slot_only("pq-slot".into());
        pq_lifecycle.current_key_package_ref = Some(vec![0x48_u8; 48]);
        store
            .put_key_package_lifecycle(0x0020, &pq_lifecycle)
            .unwrap();
        assert_eq!(
            store.key_package_lifecycle(0x0020).unwrap(),
            Some(pq_lifecycle)
        );
        assert_eq!(
            store
                .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)
                .unwrap(),
            Some(lifecycle)
        );

        let mut first = obligation(mid(1));
        store.put_maintenance_obligation(&first).unwrap();
        store
            .put_maintenance_obligation(&obligation(mid(2)))
            .unwrap();
        first.attempt_count = 3;
        store.put_maintenance_obligation(&first).unwrap();
        assert_eq!(
            store.maintenance_obligation(&mid(1)).unwrap(),
            Some(first.clone())
        );
        assert_eq!(
            store.list_maintenance_obligations().unwrap(),
            vec![first, obligation(mid(2))]
        );
        store.delete_maintenance_obligation(&mid(1)).unwrap();
        assert_eq!(store.maintenance_obligation(&mid(1)).unwrap(), None);
        assert_eq!(
            store.list_maintenance_obligations().unwrap(),
            vec![obligation(mid(2))]
        );

        let enrolled = |group_id| GroupMaintenanceState {
            group_id,
            enrolled_at: Some(Timestamp(10)),
            periodic_enrolled: true,
            last_own_leaf_rotation_at: None,
            next_periodic_rotation_at: None,
            leaf_refresh_due_at: None,
            post_join_history: None,
            reinit_request: None,
            reinit_candidates: Vec::new(),
            reinit_auto_upgrade: None,
        };
        store.put_group_maintenance(&enrolled(gid(1))).unwrap();
        store.put_group_maintenance(&enrolled(gid(2))).unwrap();
        store.delete_group_maintenance(&gid(1)).unwrap();
        assert_eq!(store.group_maintenance(&gid(1)).unwrap(), None);
        assert_eq!(
            store.group_maintenance(&gid(2)).unwrap(),
            Some(enrolled(gid(2)))
        );
    }

    #[test]
    fn maintenance_records_roundtrip_and_group_rows_cascade() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();

        let state = GroupMaintenanceState {
            group_id: gid(1),
            enrolled_at: Some(Timestamp(10)),
            periodic_enrolled: true,
            last_own_leaf_rotation_at: Some(Timestamp(11)),
            next_periodic_rotation_at: Some(Timestamp(12)),
            leaf_refresh_due_at: Some(Timestamp(13)),
            post_join_history: Some(cgka_traits::maintenance::PostJoinHistoryFetch {
                obligation_id: mid(9),
                deadline_at: Some(Timestamp(14)),
                completion: Some(cgka_traits::maintenance::PostJoinHistoryFetchCompletion {
                    outcome: cgka_traits::maintenance::PostJoinHistoryFetchOutcome::Fetched,
                    completed_at_ms: 15_000,
                }),
            }),
            reinit_request: None,
            reinit_candidates: Vec::new(),
            reinit_auto_upgrade: None,
        };
        store.put_group_maintenance(&state).unwrap();
        let obligation = MaintenanceObligation {
            id: mid(9),
            group_id: gid(1),
            trigger: MaintenanceTrigger::PostJoin,
            phase: MaintenancePhase::Quiet,
            created_at: Timestamp(10),
            operational_target_at: Some(Timestamp(20)),
            overdue: false,
            eose_deadline_at: None,
            grace_until: None,
            quiet_since: Some(Timestamp(11)),
            own_leaf_baseline_hash: Some(vec![4, 5, 6]),
            sampled_jitter_ms: 7,
            not_before: Some(Timestamp(12)),
            attempt_count: 0,
            semantic_rearm_count: 0,
            last_failure_code: None,
        };
        store.put_maintenance_obligation(&obligation).unwrap();

        assert_eq!(store.group_maintenance(&gid(1)).unwrap(), Some(state));
        assert_eq!(
            store.list_maintenance_obligations().unwrap(),
            vec![obligation.clone()]
        );
        assert_eq!(
            store
                .list_maintenance_obligations_for_group(&gid(1))
                .unwrap(),
            vec![obligation.clone()]
        );

        store.delete_group(&gid(1)).unwrap();
        assert_eq!(store.group_maintenance(&gid(1)).unwrap(), None);
        assert!(store.list_maintenance_obligations().unwrap().is_empty());
    }

    /// The group listing leaves out fanouts that belong to no group (a
    /// Welcome's), and the schedule listing gives every fanout's retry facts
    /// as last written, both in the full listing's order (mdk#3952).
    #[test]
    fn group_and_schedule_listings_follow_the_stored_fanouts() {
        use cgka_traits::maintenance::{
            TransportFanoutAttemptState, TransportFanoutSchedule, TransportFanoutTarget,
        };
        use cgka_traits::transport::{TransportEnvelope, TransportMessage, TransportSource};
        use cgka_traits::types::MemberId;
        use cgka_traits::{TransportEndpoint, TransportPublishTarget};

        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        let endpoint = TransportEndpoint("wss://relay.example".into());
        let target = |state, attempt_count| TransportFanoutTarget {
            endpoint: endpoint.clone(),
            state,
            attempt_count,
            last_attempt_at: Some(Timestamp(20)),
            failure_code: None,
        };
        let fanout = |id: MessageId, group_id: Option<GroupId>| {
            let recipient = MemberId::new(vec![7; 32]);
            let (envelope, publish_target) = match &group_id {
                Some(group_id) => (
                    TransportEnvelope::GroupMessage {
                        transport_group_id: vec![3; 32],
                    },
                    TransportPublishTarget::Group {
                        group_id: group_id.clone(),
                        transport_group_id: vec![3; 32],
                        endpoints: vec![endpoint.clone()],
                    },
                ),
                None => (
                    TransportEnvelope::Welcome {
                        recipient: recipient.clone(),
                    },
                    TransportPublishTarget::Inbox {
                        recipient,
                        endpoints: vec![endpoint.clone()],
                    },
                ),
            };
            DurableTransportFanout {
                id: id.clone(),
                group_id,
                evolution_id: None,
                exact_message: TransportMessage {
                    id,
                    payload: vec![9; 1_024],
                    timestamp: Timestamp(10),
                    causal_deps: Vec::new(),
                    source: TransportSource("nostr".into()),
                    envelope,
                },
                pow_message: None,
                target: publish_target,
                targets: vec![target(TransportFanoutAttemptState::Unattempted, 0)],
                required_acks: 1,
                evolution_confirmed: false,
                possible_exposure: false,
                created_at: Timestamp(10),
                bounded_until: Some(Timestamp(100)),
            }
        };
        let mut welcome = fanout(mid(1), None);
        let message = fanout(mid(2), Some(gid(1)));
        store.put_transport_fanout(&welcome).unwrap();
        store.put_transport_fanout(&message).unwrap();
        welcome.targets = vec![target(TransportFanoutAttemptState::AttemptedFailed, 1)];
        welcome.bounded_until = Some(Timestamp(200));
        store.put_transport_fanout(&welcome).unwrap();

        assert_eq!(
            store.list_group_transport_fanouts().unwrap(),
            vec![message.clone()]
        );
        assert_eq!(
            store.list_transport_fanout_schedules().unwrap(),
            vec![
                TransportFanoutSchedule {
                    id: mid(1),
                    evolution_id: None,
                    evolution_confirmed: false,
                    targets: vec![target(TransportFanoutAttemptState::AttemptedFailed, 1)],
                    bounded_until: Some(Timestamp(200)),
                },
                TransportFanoutSchedule {
                    id: mid(2),
                    evolution_id: None,
                    evolution_confirmed: false,
                    targets: vec![target(TransportFanoutAttemptState::Unattempted, 0)],
                    bounded_until: Some(Timestamp(100)),
                },
            ]
        );
    }

    #[test]
    fn ordered_record_allocation_is_atomic_across_concurrent_writers() {
        use std::sync::{Arc, Barrier};

        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        let writers = 16u8;
        let barrier = Arc::new(Barrier::new(usize::from(writers)));
        let handles = (0..writers)
            .map(|index| {
                let store = store.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    store
                        .put_maintenance_obligation(&obligation(mid(index.saturating_add(1))))
                        .unwrap();
                })
            })
            .collect::<Vec<_>>();
        for handle in handles {
            handle.join().unwrap();
        }

        let (rows, distinct_orders): (i64, i64) = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT COUNT(*), COUNT(DISTINCT insert_order)
                 FROM cgka_maintenance_obligations",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(rows, i64::from(writers));
        assert_eq!(distinct_orders, rows);
    }

    /// The policy persists as 0 (disabled) or 1 (enabled for new groups, the
    /// migration's default), and any other stored value is refused.
    #[test]
    fn periodic_policy_defaults_enabled_for_new_groups_and_roundtrips() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let stored = |value: Option<i64>| {
            let conn = store.lock().unwrap();
            if let Some(value) = value {
                conn.execute(
                    "UPDATE cgka_maintenance_settings SET periodic_policy = ?1",
                    [value],
                )
                .unwrap();
            }
            conn.query_row(
                "SELECT periodic_policy FROM cgka_maintenance_settings",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
        };
        assert_eq!(
            store.periodic_maintenance_policy().unwrap(),
            PeriodicMaintenancePolicy::EnabledForNewGroups
        );
        assert_eq!(stored(None), 1);
        store
            .put_periodic_maintenance_policy(PeriodicMaintenancePolicy::Disabled)
            .unwrap();
        assert_eq!(stored(None), 0);
        assert_eq!(
            store.periodic_maintenance_policy().unwrap(),
            PeriodicMaintenancePolicy::Disabled
        );

        stored(Some(2));
        let result = store.periodic_maintenance_policy();
        assert!(
            matches!(&result, Err(StorageError::Serialization(message))
                if message == "invalid persisted periodic maintenance policy"),
            "{result:?}"
        );
    }

    #[test]
    fn list_reinit_guard_group_ids_filters_maintenance_rows_and_skips_corrupt_bytes() {
        use cgka_traits::maintenance::{ReInitCandidate, ReInitRequest};
        use cgka_traits::types::{EpochId, MemberId};
        use std::collections::HashSet;

        let store = SqliteAccountStorage::in_memory().unwrap();
        for n in 1u8..=4u8 {
            store.put_group(&sample_group(gid(n), 0, 0)).unwrap();
        }

        // Row 1: normal maintenance row (no ReInit staging).
        let base_state = |id: u8| GroupMaintenanceState {
            group_id: gid(id),
            enrolled_at: Some(Timestamp(10)),
            periodic_enrolled: true,
            last_own_leaf_rotation_at: None,
            next_periodic_rotation_at: None,
            leaf_refresh_due_at: None,
            post_join_history: None,
            reinit_request: None,
            reinit_candidates: Vec::new(),
            reinit_auto_upgrade: None,
        };
        store.put_group_maintenance(&base_state(1)).unwrap();

        // Row 2: active `reinit_request`.
        let mut req_state = base_state(2);
        req_state.reinit_request = Some(ReInitRequest {
            target_ciphersuite: 0x0020,
            new_group_id: gid(20),
            primary_creator_signature_key: vec![0xaa; 32],
            staged_offers: Vec::new(),
            last_prepared_epoch: Some(EpochId(1)),
            requested_at_ms: 1000,
        });
        store.put_group_maintenance(&req_state).unwrap();

        // Row 3: non-empty `reinit_candidates`.
        let mut cand_state = base_state(3);
        cand_state.reinit_candidates.push(ReInitCandidate {
            group_id: gid(3),
            source_epoch: EpochId(1),
            old_ciphersuite: 0x0001,
            commit_id: mid(30),
            content_commit_id: mid(31),
            commit_digest: [0u8; 32],
            actor: MemberId::new(vec![0xbb; 32]),
            old_creator_leaf_index: 0,
            local_was_committer_leaf: false,
            proposal_tls: Vec::new(),
            new_group_id: gid(30),
            new_version: 1,
            new_ciphersuite: 0x0020,
            new_extensions_tls: Vec::new(),
            primary_creator_signature_key: vec![0xcc; 32],
            old_leaf_keys: Vec::new(),
            former_members: Vec::new(),
        });
        store.put_group_maintenance(&cand_state).unwrap();

        // Row 4: non-JSON blob bytes in `cgka_group_maintenance` must be skipped safely.
        store
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO cgka_group_maintenance (group_id, record) VALUES (?1, ?2)",
                params![gid(4).as_slice(), b"\xff\x00not-json".as_slice()],
            )
            .unwrap();

        let listed: HashSet<GroupId> = store
            .list_reinit_guard_group_ids(&[gid(1), gid(2), gid(3), gid(4)])
            .unwrap()
            .into_iter()
            .collect();
        let expected: HashSet<GroupId> = [gid(2), gid(3)].into_iter().collect();
        assert_eq!(listed, expected);
    }
}

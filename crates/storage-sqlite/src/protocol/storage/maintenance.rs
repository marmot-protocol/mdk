use super::record_codec::{
    decode_transport_fanout, encode_compacted_transport_fanout, encode_transport_fanout,
};
use crate::base::connection::CachedSql;
use crate::base::connection::retry_on_busy;
use crate::{SqliteAccountStorage, SqliteResultExt, deserialize, message_state_to_i64, serialize};
use cgka_traits::maintenance::{
    DurableGroupEvolution, DurableTransportFanout, GroupMaintenanceState, KeyPackageLifecycleState,
    MaintenanceObligation, PeriodicMaintenancePolicy, TransportFanoutAttemptState,
    TransportFanoutSchedule,
};
use cgka_traits::message::{MessageState, StoredMessagePayload};
use cgka_traits::storage::{MaintenanceStorage, StorageError, StorageResult};
use cgka_traits::transport::TransportEnvelope;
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
        let schedule = serialize(&record.schedule())?;
        if is_completed_welcome_fanout(record) {
            let op = || {
                self.connection.with_transaction(|| {
                    let conn = self.lock()?;
                    let can_compact = welcome_message_is_processed(&conn, &record.id)?
                        && !welcome_referenced_by_outbound_fanout_on_connection(&conn, &record.id)?;
                    let serialized = if can_compact {
                        encode_compacted_transport_fanout(record)?
                    } else {
                        encode_transport_fanout(record)?
                    };
                    upsert_transport_fanout_on_connection(&conn, record, &serialized, &schedule)?;
                    if can_compact {
                        strip_dead_welcome_rewrap_material_on_connection(&conn, &record.id)?;
                    }
                    Ok(())
                })
            };
            return write(self, op);
        }
        let serialized = encode_transport_fanout(record)?;
        write(self, || {
            let conn = self.lock()?;
            upsert_transport_fanout_on_connection(&conn, record, &serialized, &schedule)
        })
    }

    fn transport_fanout(&self, id: &MessageId) -> StorageResult<Option<DurableTransportFanout>> {
        self.lock()?
            .query_row_cached(
                "SELECT record FROM cgka_transport_fanout WHERE id = ?1",
                params![id.as_slice()],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()
            .storage()?
            .map(|bytes| decode_transport_fanout(&bytes))
            .transpose()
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
                records.insert(MessageId::new(id), decode_transport_fanout(&record)?);
            }
        }
        Ok(records)
    }

    fn list_transport_fanouts(&self) -> StorageResult<Vec<DurableTransportFanout>> {
        let connection = self.lock()?;
        let mut statement = connection
            .prepare_cached("SELECT record FROM cgka_transport_fanout ORDER BY insert_order")
            .storage()?;
        let records = statement
            .query_map([], |row| row.get::<_, Vec<u8>>(0))
            .storage()?
            .collect::<Result<Vec<_>, _>>()
            .storage()?;
        records
            .iter()
            .map(|bytes| decode_transport_fanout(bytes))
            .collect()
    }

    fn list_group_transport_fanouts(&self) -> StorageResult<Vec<DurableTransportFanout>> {
        let connection = self.lock()?;
        let mut statement = connection
            .prepare_cached(
                "SELECT record FROM cgka_transport_fanout
                 WHERE group_id IS NOT NULL ORDER BY insert_order",
            )
            .storage()?;
        let records = statement
            .query_map([], |row| row.get::<_, Vec<u8>>(0))
            .storage()?
            .collect::<Result<Vec<_>, _>>()
            .storage()?;
        records
            .iter()
            .map(|bytes| decode_transport_fanout(bytes))
            .collect()
    }

    fn list_transport_fanout_schedules(&self) -> StorageResult<Vec<TransportFanoutSchedule>> {
        list_ordered_column(
            self,
            "SELECT schedule FROM cgka_transport_fanout ORDER BY insert_order",
        )
    }

    fn delete_transport_fanout(&self, id: &MessageId) -> StorageResult<()> {
        // When maintenance expires a delivered (`Processed`) Welcome's fanout
        // (e.g. a secondary inbox relay stayed down for the full retention
        // window), also strip dead `rewrap_material` from its `cgka_messages`
        // row in the same transaction.
        write(self, || {
            self.connection.with_transaction(|| {
                let conn = self.lock()?;
                conn.execute_cached(
                    "DELETE FROM cgka_transport_fanout WHERE id = ?1",
                    params![id.as_slice()],
                )
                .storage()?;
                if welcome_message_is_processed(&conn, id)? {
                    strip_dead_welcome_rewrap_material_on_connection(&conn, id)?;
                }
                Ok(())
            })
        })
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

fn upsert_transport_fanout_on_connection(
    conn: &rusqlite::Connection,
    record: &DurableTransportFanout,
    serialized: &[u8],
    schedule: &[u8],
) -> StorageResult<()> {
    conn.execute_cached(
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
}

/// Whether `record` is a Welcome fanout whose delivery policy is met and every
/// snapshotted target is terminal (`Accepted` or `PolicyProhibited`), so no
/// relay retry or secondary catch-up will ever need its payload bytes again.
pub(super) fn is_completed_welcome_fanout(record: &DurableTransportFanout) -> bool {
    if !matches!(
        record.exact_message.envelope,
        TransportEnvelope::Welcome { .. }
    ) || record.group_id.is_some()
        || record.evolution_id.is_some()
        || record.targets.is_empty()
    {
        return false;
    }
    let mut accepted = 0_usize;
    for target in &record.targets {
        match target.state {
            TransportFanoutAttemptState::Accepted => accepted += 1,
            TransportFanoutAttemptState::PolicyProhibited => {}
            TransportFanoutAttemptState::Unattempted
            | TransportFanoutAttemptState::AttemptedFailed => return false,
        }
    }
    accepted >= record.required_acks.max(1)
}

fn welcome_message_is_processed(
    conn: &rusqlite::Connection,
    id: &MessageId,
) -> StorageResult<bool> {
    let row: Option<(i64, i64, Option<Vec<u8>>)> = conn
        .query_row_cached(
            "SELECT state, storage_format, payload FROM cgka_messages WHERE id = ?1",
            params![id.as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .storage()?;
    let Some((state, storage_format, payload)) = row else {
        return Ok(false);
    };
    if state != message_state_to_i64(MessageState::Processed) || storage_format != 2 {
        return Ok(false);
    }
    Ok(payload.as_deref().is_some_and(|bytes| {
        matches!(
            StoredMessagePayload::decode(bytes),
            Ok(StoredMessagePayload::OutboundWelcome { .. })
        )
    }))
}

/// Drop `rewrap_material` from a delivered (`Processed`) `OutboundWelcome` row
/// once its fanout is completely settled; `rewrap_material` is used solely to
/// mine NIP-13 PoW wraps during active/retrying relay passes.
fn strip_dead_welcome_rewrap_material_on_connection(
    conn: &rusqlite::Connection,
    id: &MessageId,
) -> StorageResult<()> {
    let row: Option<(i64, Option<Vec<u8>>)> = conn
        .query_row_cached(
            "SELECT storage_format, payload FROM cgka_messages WHERE id = ?1",
            params![id.as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .storage()?;
    let Some((2, Some(payload_bytes))) = row else {
        return Ok(());
    };
    let Ok(decoded) = StoredMessagePayload::decode(&payload_bytes) else {
        return Ok(());
    };
    if !matches!(
        decoded,
        StoredMessagePayload::OutboundWelcome {
            rewrap_material: Some(_),
            ..
        }
    ) {
        return Ok(());
    }
    let stripped = decoded
        .with_rewrap_material(None)
        .encode()
        .map_err(|error| StorageError::Serialization(error.to_string()))?;
    conn.execute_cached(
        "UPDATE cgka_messages SET payload = ?1 WHERE id = ?2 AND storage_format = 2",
        params![stripped, id.as_slice()],
    )
    .storage()?;
    Ok(())
}

/// Whether any unreleased `cgka_outbound_fanout` row still references
/// `welcome_id` in `pending_post_confirmation_welcomes`.
///
/// Uses the indexed `cgka_outbound_fanout_pending_welcomes` child table
/// (migration `0264`) so checking never scans or parses
/// `cgka_outbound_fanout.record` payloads.
fn welcome_referenced_by_outbound_fanout_on_connection(
    conn: &rusqlite::Connection,
    welcome_id: &MessageId,
) -> StorageResult<bool> {
    conn.query_row_cached(
        "SELECT EXISTS(SELECT 1 FROM cgka_outbound_fanout_pending_welcomes WHERE welcome_id = ?1)",
        params![welcome_id.as_slice()],
        |row| row.get(0),
    )
    .storage()
}

/// Compact a completed Welcome `cgka_transport_fanout` row (and strip dead
/// `rewrap_material` from its `cgka_messages` row) inside the caller's
/// transaction once the Welcome is `MessageState::Processed`, all targets are
/// terminal, and no `cgka_outbound_fanout` row still references it.
pub(super) fn compact_completed_welcome_fanout_on_connection(
    conn: &rusqlite::Connection,
    id: &MessageId,
) -> StorageResult<()> {
    let Some(raw) = conn
        .query_row_cached(
            "SELECT record FROM cgka_transport_fanout WHERE id = ?1",
            params![id.as_slice()],
            |row| row.get::<_, Vec<u8>>(0),
        )
        .optional()
        .storage()?
    else {
        return Ok(());
    };
    let Ok(fanout) = decode_transport_fanout(&raw) else {
        return Ok(());
    };
    if !is_completed_welcome_fanout(&fanout)
        || !welcome_message_is_processed(conn, id)?
        || welcome_referenced_by_outbound_fanout_on_connection(conn, id)?
    {
        return Ok(());
    }
    if !fanout.exact_message.payload.is_empty() || fanout.pow_message.is_some() {
        let compacted = encode_compacted_transport_fanout(&fanout)?;
        conn.execute_cached(
            "UPDATE cgka_transport_fanout SET record = ?1 WHERE id = ?2",
            params![compacted, id.as_slice()],
        )
        .storage()?;
    }
    strip_dead_welcome_rewrap_material_on_connection(conn, id)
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

    #[test]
    fn legacy_json_and_binary_transport_fanouts_coexist_across_all_read_paths() {
        use cgka_traits::maintenance::{TransportFanoutAttemptState, TransportFanoutTarget};
        use cgka_traits::transport::{TransportEnvelope, TransportMessage, TransportSource};
        use cgka_traits::types::MemberId;
        use cgka_traits::{TransportEndpoint, TransportPublishTarget};

        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();

        let legacy_group_fanout = DurableTransportFanout {
            id: mid(1),
            group_id: Some(gid(1)),
            evolution_id: Some(mid(10)),
            exact_message: TransportMessage {
                id: mid(1),
                payload: vec![0x41; 2_048],
                timestamp: Timestamp(10),
                causal_deps: Vec::new(),
                source: TransportSource("nostr".into()),
                envelope: TransportEnvelope::GroupMessage {
                    transport_group_id: vec![0x33; 32],
                },
            },
            pow_message: None,
            target: TransportPublishTarget::Group {
                group_id: gid(1),
                transport_group_id: vec![0x33; 32],
                endpoints: vec![TransportEndpoint("wss://group.example".into())],
            },
            targets: vec![TransportFanoutTarget {
                endpoint: TransportEndpoint("wss://group.example".into()),
                state: TransportFanoutAttemptState::Unattempted,
                attempt_count: 0,
                last_attempt_at: None,
                failure_code: None,
            }],
            required_acks: 1,
            evolution_confirmed: false,
            possible_exposure: false,
            created_at: Timestamp(10),
            bounded_until: Some(Timestamp(100)),
        };
        store
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO cgka_transport_fanout (id, group_id, insert_order, record, schedule)
                 VALUES (?1, ?2, 1, ?3, ?4)",
                params![
                    legacy_group_fanout.id.as_slice(),
                    gid(1).as_slice(),
                    serde_json::to_vec(&legacy_group_fanout).unwrap(),
                    serde_json::to_vec(&legacy_group_fanout.schedule()).unwrap(),
                ],
            )
            .unwrap();

        let recipient = MemberId::new(vec![0x77; 32]);
        let binary_welcome_fanout = DurableTransportFanout {
            id: mid(2),
            group_id: None,
            evolution_id: None,
            exact_message: TransportMessage {
                id: mid(2),
                payload: vec![0x42; 4_096],
                timestamp: Timestamp(20),
                causal_deps: Vec::new(),
                source: TransportSource("nostr".into()),
                envelope: TransportEnvelope::Welcome {
                    recipient: recipient.clone(),
                },
            },
            pow_message: None,
            target: TransportPublishTarget::Inbox {
                recipient,
                endpoints: vec![TransportEndpoint("wss://inbox.example".into())],
            },
            targets: vec![TransportFanoutTarget {
                endpoint: TransportEndpoint("wss://inbox.example".into()),
                state: TransportFanoutAttemptState::AttemptedFailed,
                attempt_count: 1,
                last_attempt_at: Some(Timestamp(25)),
                failure_code: Some("timeout".into()),
            }],
            required_acks: 1,
            evolution_confirmed: false,
            possible_exposure: false,
            created_at: Timestamp(20),
            bounded_until: Some(Timestamp(200)),
        };
        store.put_transport_fanout(&binary_welcome_fanout).unwrap();

        // New write emits MDKTF v1 binary envelope while legacy row stays readable as JSON.
        let stored_binary: Vec<u8> = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT record FROM cgka_transport_fanout WHERE id = ?1",
                params![mid(2).as_slice()],
                |row| row.get(0),
            )
            .unwrap();
        assert!(stored_binary.starts_with(b"MDKTF\0\x01"));

        assert_eq!(
            store.transport_fanout(&mid(1)).unwrap(),
            Some(legacy_group_fanout.clone())
        );
        assert_eq!(
            store.transport_fanout(&mid(2)).unwrap(),
            Some(binary_welcome_fanout.clone())
        );
        let by_ids = store.transport_fanouts_by_ids(&[mid(1), mid(2)]).unwrap();
        assert_eq!(by_ids.get(&mid(1)), Some(&legacy_group_fanout));
        assert_eq!(by_ids.get(&mid(2)), Some(&binary_welcome_fanout));
        assert_eq!(
            store.list_transport_fanouts().unwrap(),
            vec![legacy_group_fanout.clone(), binary_welcome_fanout.clone()]
        );
        assert_eq!(
            store.list_group_transport_fanouts().unwrap(),
            vec![legacy_group_fanout.clone()]
        );
        assert_eq!(
            store.list_transport_fanout_schedules().unwrap(),
            vec![
                legacy_group_fanout.schedule(),
                binary_welcome_fanout.schedule(),
            ]
        );
    }

    #[test]
    fn completed_welcome_fanout_compacts_atomically_and_preserves_owed_and_secondary_invariants() {
        use cgka_traits::maintenance::{TransportFanoutAttemptState, TransportFanoutTarget};
        use cgka_traits::message::{MessageRecord, MessageState, StoredMessagePayload};
        use cgka_traits::storage::MessageStorage;
        use cgka_traits::transport::{TransportEnvelope, TransportMessage, TransportSource};
        use cgka_traits::types::{EpochId, MemberId};
        use cgka_traits::{TransportEndpoint, TransportPublishTarget};

        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();

        let make_welcome =
            |id_byte: u8, payload_len: usize, targets: Vec<TransportFanoutTarget>| {
                let recipient = MemberId::new(vec![0xAA; 32]);
                let msg = TransportMessage {
                    id: mid(id_byte),
                    payload: vec![b'W'; payload_len],
                    timestamp: Timestamp(100),
                    causal_deps: Vec::new(),
                    source: TransportSource("nostr".into()),
                    envelope: TransportEnvelope::Welcome {
                        recipient: recipient.clone(),
                    },
                };
                let endpoints = targets.iter().map(|t| t.endpoint.clone()).collect();
                let fanout = DurableTransportFanout {
                    id: mid(id_byte),
                    group_id: None,
                    evolution_id: None,
                    exact_message: msg.clone(),
                    pow_message: Some(TransportMessage {
                        id: mid(id_byte.wrapping_add(100)),
                        payload: vec![b'P'; payload_len],
                        ..msg.clone()
                    }),
                    target: TransportPublishTarget::Inbox {
                        recipient,
                        endpoints,
                    },
                    targets,
                    required_acks: 1,
                    evolution_confirmed: false,
                    possible_exposure: false,
                    created_at: Timestamp(100),
                    bounded_until: Some(Timestamp(86_500)),
                };
                let message_record = MessageRecord {
                    id: mid(id_byte),
                    group_id: gid(1),
                    epoch: EpochId(0),
                    state: MessageState::Sent,
                    payload: StoredMessagePayload::outbound_welcome(msg, None, None, None)
                        .with_rewrap_material(Some(vec![0xCC; payload_len]))
                        .encode()
                        .unwrap(),
                    deferred_peel: None,
                };
                (fanout, message_record)
            };
        let target = |url: &str, state: TransportFanoutAttemptState| TransportFanoutTarget {
            endpoint: TransportEndpoint(url.into()),
            state,
            attempt_count: 1,
            last_attempt_at: Some(Timestamp(105)),
            failure_code: None,
        };
        let raw_fanout_len = |id: &MessageId| -> usize {
            store
                .lock()
                .unwrap()
                .query_row(
                    "SELECT length(record) FROM cgka_transport_fanout WHERE id = ?1",
                    params![id.as_slice()],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap() as usize
        };

        // 1. Crash-recovery invariant: all targets Accepted while cgka_messages is STILL Sent
        //    must retain full payload + pow_message + rewrap_material until Processed commits.
        let (fanout_one, msg_one) = make_welcome(
            1,
            64_000,
            vec![target(
                "wss://inbox-1.example",
                TransportFanoutAttemptState::Accepted,
            )],
        );
        store.put_message(&msg_one).unwrap();
        store.put_transport_fanout(&fanout_one).unwrap();
        assert_eq!(
            store.transport_fanout(&mid(1)).unwrap(),
            Some(fanout_one.clone())
        );
        assert!(
            StoredMessagePayload::decode(&store.get_message(&mid(1)).unwrap().payload)
                .unwrap()
                .welcome_rewrap_material()
                .is_some(),
            "owed Welcome keeps rewrap_material until settled"
        );

        // Atomicity: a fault during fanout compaction rolls back the Processed transition too.
        store
            .lock()
            .unwrap()
            .execute_batch(
                "CREATE TEMP TRIGGER fail_fanout_compact BEFORE UPDATE ON cgka_transport_fanout
                 BEGIN SELECT RAISE(ABORT, 'compact-fault'); END;",
            )
            .unwrap();
        let failed = store.update_message_state(&mid(1), MessageState::Processed);
        assert!(
            matches!(&failed, Err(StorageError::Backend(msg)) if msg.contains("compact-fault")),
            "{failed:?}"
        );
        assert_eq!(
            store.get_message(&mid(1)).unwrap().state,
            MessageState::Sent,
            "failed compaction must roll back state transition"
        );
        assert_eq!(
            store.transport_fanout(&mid(1)).unwrap(),
            Some(fanout_one.clone())
        );
        store
            .lock()
            .unwrap()
            .execute_batch("DROP TRIGGER fail_fanout_compact")
            .unwrap();

        // Once Processed commits, both the fanout payload and dead rewrap_material compact atomically.
        store
            .update_message_state(&mid(1), MessageState::Processed)
            .unwrap();
        assert!(raw_fanout_len(&mid(1)) < 512);
        let compacted = store.transport_fanout(&mid(1)).unwrap().unwrap();
        assert!(compacted.exact_message.payload.is_empty());
        assert!(compacted.pow_message.is_none());
        assert_eq!(compacted.targets, fanout_one.targets);
        assert_eq!(
            compacted.exact_message.envelope,
            fanout_one.exact_message.envelope
        );
        let settled_msg = store.get_message(&mid(1)).unwrap();
        assert_eq!(settled_msg.state, MessageState::Processed);
        let decoded_settled = StoredMessagePayload::decode(&settled_msg.payload).unwrap();
        assert!(decoded_settled.welcome_rewrap_material().is_none());
        assert_eq!(
            decoded_settled.as_outbound_welcome().unwrap().payload.len(),
            64_000,
            "delivered Welcome message bytes stay intact"
        );

        // 2. Secondary catch-up invariant: [Accepted, AttemptedFailed] meets required_acks=1
        //    so cgka_messages becomes Processed, yet the fanout & rewrap_material stay intact
        //    until the secondary relay finishes.
        let (mut fanout_two, msg_two) = make_welcome(
            2,
            64_000,
            vec![
                target(
                    "wss://primary.example",
                    TransportFanoutAttemptState::Accepted,
                ),
                target(
                    "wss://secondary.example",
                    TransportFanoutAttemptState::AttemptedFailed,
                ),
            ],
        );
        store.put_message(&msg_two).unwrap();
        store.put_transport_fanout(&fanout_two).unwrap();
        store
            .update_message_state(&mid(2), MessageState::Processed)
            .unwrap();
        assert_eq!(
            store.transport_fanout(&mid(2)).unwrap(),
            Some(fanout_two.clone()),
            "secondary catch-up must keep full exact_message and pow_message"
        );
        assert!(
            StoredMessagePayload::decode(&store.get_message(&mid(2)).unwrap().payload)
                .unwrap()
                .welcome_rewrap_material()
                .is_some(),
            "secondary catch-up must keep rewrap_material for PoW retries"
        );

        // Pass 2: secondary accepts -> put_transport_fanout sees Processed and compacts immediately.
        fanout_two.targets[1].state = TransportFanoutAttemptState::Accepted;
        store.put_transport_fanout(&fanout_two).unwrap();
        assert!(raw_fanout_len(&mid(2)) < 512);
        let compacted_two = store.transport_fanout(&mid(2)).unwrap().unwrap();
        assert!(compacted_two.exact_message.payload.is_empty());
        assert!(compacted_two.pow_message.is_none());
        assert_eq!(compacted_two.targets, fanout_two.targets);
        assert!(
            StoredMessagePayload::decode(&store.get_message(&mid(2)).unwrap().payload)
                .unwrap()
                .welcome_rewrap_material()
                .is_none()
        );

        // 3. PolicyProhibited is terminal alongside Accepted when required_acks is met.
        let (fanout_three, msg_three) = make_welcome(
            3,
            32_000,
            vec![
                target("wss://ok.example", TransportFanoutAttemptState::Accepted),
                target(
                    "wss://prohibited.example",
                    TransportFanoutAttemptState::PolicyProhibited,
                ),
            ],
        );
        store.put_message(&msg_three).unwrap();
        store.put_transport_fanout(&fanout_three).unwrap();
        store
            .update_message_state(&mid(3), MessageState::Processed)
            .unwrap();
        assert!(raw_fanout_len(&mid(3)) < 512);

        // 3b. When a secondary relay never accepts and maintenance later deletes
        //     the expired fanout for a Processed Welcome, dead rewrap_material
        //     is still stripped atomically.
        let (fanout_expired_sec, msg_expired_sec) = make_welcome(
            8,
            32_000,
            vec![
                target("wss://ok.example", TransportFanoutAttemptState::Accepted),
                target(
                    "wss://down-forever.example",
                    TransportFanoutAttemptState::AttemptedFailed,
                ),
            ],
        );
        store.put_message(&msg_expired_sec).unwrap();
        store.put_transport_fanout(&fanout_expired_sec).unwrap();
        store
            .update_message_state(&mid(8), MessageState::Processed)
            .unwrap();
        assert!(
            StoredMessagePayload::decode(&store.get_message(&mid(8)).unwrap().payload)
                .unwrap()
                .welcome_rewrap_material()
                .is_some(),
            "secondary retry window keeps rewrap_material until fanout settles or expires"
        );
        store.delete_transport_fanout(&mid(8)).unwrap();
        assert!(store.transport_fanout(&mid(8)).unwrap().is_none());
        assert!(
            StoredMessagePayload::decode(&store.get_message(&mid(8)).unwrap().payload)
                .unwrap()
                .welcome_rewrap_material()
                .is_none(),
            "deleting an expired Processed Welcome fanout strips dead rewrap_material"
        );

        // 4. Unmet Welcome, standalone fanout (no message row), and evolution commits never compact.
        let (fanout_standalone, _) = make_welcome(
            4,
            16_000,
            vec![target(
                "wss://inbox-4.example",
                TransportFanoutAttemptState::Accepted,
            )],
        );
        store.put_transport_fanout(&fanout_standalone).unwrap();
        assert_eq!(
            store.transport_fanout(&mid(4)).unwrap(),
            Some(fanout_standalone)
        );

        let evolution_fanout = DurableTransportFanout {
            id: mid(5),
            group_id: Some(gid(1)),
            evolution_id: Some(mid(50)),
            exact_message: TransportMessage {
                id: mid(5),
                payload: vec![0xEE; 16_000],
                timestamp: Timestamp(100),
                causal_deps: Vec::new(),
                source: TransportSource("nostr".into()),
                envelope: TransportEnvelope::GroupMessage {
                    transport_group_id: vec![0x33; 32],
                },
            },
            pow_message: None,
            target: TransportPublishTarget::Group {
                group_id: gid(1),
                transport_group_id: vec![0x33; 32],
                endpoints: vec![TransportEndpoint("wss://group.example".into())],
            },
            targets: vec![target(
                "wss://group.example",
                TransportFanoutAttemptState::Accepted,
            )],
            required_acks: 1,
            evolution_confirmed: true,
            possible_exposure: false,
            created_at: Timestamp(100),
            bounded_until: Some(Timestamp(86_500)),
        };
        store.put_transport_fanout(&evolution_fanout).unwrap();
        assert_eq!(
            store.transport_fanout(&mid(5)).unwrap(),
            Some(evolution_fanout)
        );

        // 5. While an `OutboundFanout` in `cgka_outbound_fanout` still lists a Welcome in
        //    `pending_post_confirmation_welcomes`, marking that Welcome Processed must keep its
        //    full `exact_message` until the parent commit clears or deletes the reference.
        use cgka_traits::storage::OutboundFanoutStorage;
        use cgka_traits::{FanoutPendingKind, OutboundFanout, TransportPublishRequest};

        for release_via_delete in [false, true] {
            let welcome_id_byte = if release_via_delete { 7 } else { 6 };
            let commit_id_byte = if release_via_delete { 61 } else { 60 };
            let (welcome_fanout, welcome_msg) = make_welcome(
                welcome_id_byte,
                32_000,
                vec![target(
                    "wss://inbox-ref.example",
                    TransportFanoutAttemptState::Accepted,
                )],
            );
            store.put_message(&welcome_msg).unwrap();
            store.put_transport_fanout(&welcome_fanout).unwrap();

            let mut commit_outbound = OutboundFanout::stage_with_post_confirmation_welcomes(
                TransportPublishRequest {
                    account_id: MemberId::new(vec![0xA1; 32]),
                    message: TransportMessage {
                        id: mid(commit_id_byte),
                        payload: vec![0xCC; 128],
                        timestamp: Timestamp(100),
                        causal_deps: Vec::new(),
                        source: TransportSource("nostr".into()),
                        envelope: TransportEnvelope::GroupMessage {
                            transport_group_id: vec![0x33; 32],
                        },
                    },
                    target: TransportPublishTarget::Group {
                        group_id: gid(1),
                        transport_group_id: vec![0x33; 32],
                        endpoints: vec![TransportEndpoint("wss://group.example".into())],
                    },
                    required_acks: 1,
                },
                Some(cgka_traits::engine_state::PendingStateRef::new(9)),
                Some(gid(1)),
                100,
                None,
                Some(FanoutPendingKind::CreateGroup),
                vec![welcome_fanout.exact_message.clone()],
            )
            .unwrap();
            store.put_outbound_fanout(&commit_outbound).unwrap();

            // Marking the Welcome Processed while referenced must NOT compact it.
            store
                .update_message_state(&mid(welcome_id_byte), MessageState::Processed)
                .unwrap();
            assert_eq!(
                store.transport_fanout(&mid(welcome_id_byte)).unwrap(),
                Some(welcome_fanout.clone()),
                "referenced pending post-confirmation Welcome must retain exact_message"
            );
            // Re-writing the Welcome fanout while still referenced also must NOT compact it.
            store.put_transport_fanout(&welcome_fanout).unwrap();
            assert_eq!(
                store.transport_fanout(&mid(welcome_id_byte)).unwrap(),
                Some(welcome_fanout.clone())
            );

            // Releasing the reference (via put_outbound_fanout or delete_outbound_fanout)
            // compacts the already-Processed Welcome fanout atomically.
            if release_via_delete {
                store.delete_outbound_fanout(&mid(commit_id_byte)).unwrap();
            } else {
                assert!(commit_outbound.mark_post_confirmation_welcomes_released());
                store.put_outbound_fanout(&commit_outbound).unwrap();
            }
            assert!(raw_fanout_len(&mid(welcome_id_byte)) < 512);
            let compacted = store
                .transport_fanout(&mid(welcome_id_byte))
                .unwrap()
                .unwrap();
            assert!(compacted.exact_message.payload.is_empty());
            assert!(compacted.pow_message.is_none());
            assert!(
                StoredMessagePayload::decode(
                    &store.get_message(&mid(welcome_id_byte)).unwrap().payload
                )
                .unwrap()
                .welcome_rewrap_material()
                .is_none()
            );
        }
    }

    #[test]
    fn settled_and_released_50_post_confirmation_welcomes_never_scan_outbound_fanout_records() {
        use cgka_traits::maintenance::{TransportFanoutAttemptState, TransportFanoutTarget};
        use cgka_traits::message::{MessageRecord, MessageState, StoredMessagePayload};
        use cgka_traits::storage::{MessageStorage, OutboundFanoutStorage};
        use cgka_traits::transport::{TransportEnvelope, TransportMessage, TransportSource};
        use cgka_traits::types::{EpochId, MemberId};
        use cgka_traits::{
            FanoutPendingKind, OutboundFanout, TransportEndpoint, TransportPublishRequest,
            TransportPublishTarget,
        };
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        let welcome_count = 50_u8;
        let mut welcome_msgs = Vec::with_capacity(usize::from(welcome_count));
        for i in 1..=welcome_count {
            let msg = TransportMessage {
                id: mid(i),
                payload: vec![i; 4_096],
                timestamp: Timestamp(100),
                causal_deps: Vec::new(),
                source: TransportSource("nostr".into()),
                envelope: TransportEnvelope::Welcome {
                    recipient: MemberId::new(vec![i; 32]),
                },
            };
            let fanout = DurableTransportFanout {
                id: mid(i),
                group_id: None,
                evolution_id: None,
                exact_message: msg.clone(),
                pow_message: None,
                target: TransportPublishTarget::Inbox {
                    recipient: MemberId::new(vec![i; 32]),
                    endpoints: vec![TransportEndpoint("wss://inbox.example".into())],
                },
                targets: vec![TransportFanoutTarget {
                    endpoint: TransportEndpoint("wss://inbox.example".into()),
                    state: TransportFanoutAttemptState::Accepted,
                    attempt_count: 1,
                    last_attempt_at: Some(Timestamp(105)),
                    failure_code: None,
                }],
                required_acks: 1,
                evolution_confirmed: false,
                possible_exposure: false,
                created_at: Timestamp(100),
                bounded_until: Some(Timestamp(86_500)),
            };
            let record = MessageRecord {
                id: mid(i),
                group_id: gid(1),
                epoch: EpochId(0),
                state: MessageState::Sent,
                payload: StoredMessagePayload::outbound_welcome(msg.clone(), None, None, None)
                    .with_rewrap_material(Some(vec![0xBB; 2_048]))
                    .encode()
                    .unwrap(),
                deferred_peel: None,
            };
            store.put_message(&record).unwrap();
            store.put_transport_fanout(&fanout).unwrap();
            welcome_msgs.push(msg);
        }

        let mut commit = OutboundFanout::stage_with_post_confirmation_welcomes(
            TransportPublishRequest {
                account_id: MemberId::new(vec![0xA1; 32]),
                message: TransportMessage {
                    id: mid(200),
                    payload: vec![0xCC; 128],
                    timestamp: Timestamp(100),
                    causal_deps: Vec::new(),
                    source: TransportSource("nostr".into()),
                    envelope: TransportEnvelope::GroupMessage {
                        transport_group_id: vec![0x33; 32],
                    },
                },
                target: TransportPublishTarget::Group {
                    group_id: gid(1),
                    transport_group_id: vec![0x33; 32],
                    endpoints: vec![TransportEndpoint("wss://group.example".into())],
                },
                required_acks: 1,
            },
            Some(cgka_traits::engine_state::PendingStateRef::new(9)),
            Some(gid(1)),
            100,
            None,
            Some(FanoutPendingKind::CreateGroup),
            welcome_msgs,
        )
        .unwrap();
        store.put_outbound_fanout(&commit).unwrap();

        // Trace across ALL 50 Processed transitions AND the final batch release
        // to prove compaction never scans `cgka_outbound_fanout.record`.
        let outbound_record_selects = Arc::new(AtomicUsize::new(0));
        let index_lookups = Arc::new(AtomicUsize::new(0));
        let record_counter = Arc::clone(&outbound_record_selects);
        let index_counter = Arc::clone(&index_lookups);
        store
            .lock()
            .unwrap()
            .trace_v2(
                rusqlite::trace::TraceEventCodes::SQLITE_TRACE_STMT,
                Some(move |event: rusqlite::trace::TraceEvent<'_>| {
                    if let rusqlite::trace::TraceEvent::Stmt(_, sql) = event {
                        if sql.contains("SELECT record FROM cgka_outbound_fanout") {
                            record_counter.fetch_add(1, Ordering::Relaxed);
                        }
                        if sql.contains("FROM cgka_outbound_fanout_pending_welcomes") {
                            index_counter.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }),
            )
            .unwrap();

        for i in 1..=welcome_count {
            store
                .update_message_state(&mid(i), MessageState::Processed)
                .unwrap();
        }
        assert_eq!(
            outbound_record_selects.load(Ordering::Relaxed),
            0,
            "50 Processed transitions must not scan cgka_outbound_fanout.record"
        );
        // None of the 50 Welcomes should have compacted while still referenced.
        for i in 1..=welcome_count {
            assert_eq!(
                store
                    .transport_fanout(&mid(i))
                    .unwrap()
                    .unwrap()
                    .exact_message
                    .payload
                    .len(),
                4_096
            );
        }

        assert!(commit.mark_post_confirmation_welcomes_released());
        store.put_outbound_fanout(&commit).unwrap();
        // Deleting the outbound fanout also reads zero `cgka_outbound_fanout.record` blobs.
        store.delete_outbound_fanout(&mid(200)).unwrap();
        store
            .lock()
            .unwrap()
            .trace_v2::<fn(rusqlite::trace::TraceEvent<'_>)>(
                rusqlite::trace::TraceEventCodes::SQLITE_TRACE_STMT,
                None,
            )
            .unwrap();

        // Exactly 1 PK lookup (`WHERE message_id = ?1`) from `put_outbound_fanout`
        // successor validation; 0 record reads during all 50 Processed transitions,
        // batch release compaction, and delete_outbound_fanout.
        assert_eq!(
            outbound_record_selects.load(Ordering::Relaxed),
            1,
            "only put_outbound_fanout's own PK lookup may read cgka_outbound_fanout.record"
        );
        assert!(
            index_lookups.load(Ordering::Relaxed) >= usize::from(welcome_count) * 2,
            "reference checks must hit cgka_outbound_fanout_pending_welcomes"
        );
        for i in 1..=welcome_count {
            let fanout = store.transport_fanout(&mid(i)).unwrap().unwrap();
            assert!(fanout.exact_message.payload.is_empty());
            assert!(
                StoredMessagePayload::decode(&store.get_message(&mid(i)).unwrap().payload)
                    .unwrap()
                    .welcome_rewrap_material()
                    .is_none()
            );
        }
    }
}

use super::record_codec::{
    decode_transport_fanout, encode_compacted_transport_fanout, encode_transport_fanout,
};
use crate::base::connection::CachedSql;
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

macro_rules! owed_post_join_maintenance_where {
    () => {
        "CASE
            WHEN instr(record, X'00') != 0
              OR COALESCE(json_valid(CAST(record AS TEXT)), 0) = 0 THEN 1
            WHEN json_type(CAST(record AS TEXT)) = 'object'
              AND json_type(CAST(record AS TEXT), '$.group_id') = 'array'
              AND json_type(CAST(record AS TEXT), '$.periodic_enrolled') IN ('true', 'false')
              AND (COALESCE(json_type(CAST(record AS TEXT), '$.enrolled_at'), 'null') = 'null'
                   OR (json_type(CAST(record AS TEXT), '$.enrolled_at') = 'integer'
                       AND typeof(json_extract(CAST(record AS TEXT), '$.enrolled_at')) = 'integer'
                       AND json_extract(CAST(record AS TEXT), '$.enrolled_at') >= 0))
              AND (COALESCE(json_type(CAST(record AS TEXT), '$.last_own_leaf_rotation_at'), 'null') = 'null'
                   OR (json_type(CAST(record AS TEXT), '$.last_own_leaf_rotation_at') = 'integer'
                       AND typeof(json_extract(CAST(record AS TEXT), '$.last_own_leaf_rotation_at')) = 'integer'
                       AND json_extract(CAST(record AS TEXT), '$.last_own_leaf_rotation_at') >= 0))
              AND (COALESCE(json_type(CAST(record AS TEXT), '$.next_periodic_rotation_at'), 'null') = 'null'
                   OR (json_type(CAST(record AS TEXT), '$.next_periodic_rotation_at') = 'integer'
                       AND typeof(json_extract(CAST(record AS TEXT), '$.next_periodic_rotation_at')) = 'integer'
                       AND json_extract(CAST(record AS TEXT), '$.next_periodic_rotation_at') >= 0))
              AND (COALESCE(json_type(CAST(record AS TEXT), '$.leaf_refresh_due_at'), 'null') = 'null'
                   OR (json_type(CAST(record AS TEXT), '$.leaf_refresh_due_at') = 'integer'
                       AND typeof(json_extract(CAST(record AS TEXT), '$.leaf_refresh_due_at')) = 'integer'
                       AND json_extract(CAST(record AS TEXT), '$.leaf_refresh_due_at') >= 0))
              AND COALESCE(json_type(CAST(record AS TEXT), '$.reinit_request'), 'null') IN ('null', 'object')
              AND COALESCE(json_type(CAST(record AS TEXT), '$.reinit_candidates'), 'array') = 'array'
              AND COALESCE(json_type(CAST(record AS TEXT), '$.reinit_auto_upgrade'), 'null') IN ('null', 'object')
              AND (
                  COALESCE(json_type(CAST(record AS TEXT), '$.post_join_history'), 'null') = 'null'
                  OR (
                      json_type(CAST(record AS TEXT), '$.post_join_history') = 'object'
                      AND json_type(CAST(record AS TEXT), '$.post_join_history.obligation_id') = 'array'
                      AND (COALESCE(json_type(CAST(record AS TEXT), '$.post_join_history.deadline_at'), 'null') = 'null'
                           OR (json_type(CAST(record AS TEXT), '$.post_join_history.deadline_at') = 'integer'
                               AND typeof(json_extract(CAST(record AS TEXT), '$.post_join_history.deadline_at')) = 'integer'
                               AND json_extract(CAST(record AS TEXT), '$.post_join_history.deadline_at') >= 0))
                      AND json_type(CAST(record AS TEXT), '$.post_join_history.completion') = 'object'
                      AND json_extract(CAST(record AS TEXT), '$.post_join_history.completion.outcome')
                          IN ('fetched', 'deadline_expired')
                      AND json_type(CAST(record AS TEXT), '$.post_join_history.completion.completed_at_ms') = 'integer'
                      AND typeof(json_extract(CAST(record AS TEXT), '$.post_join_history.completion.completed_at_ms')) = 'integer'
                      AND json_extract(CAST(record AS TEXT), '$.post_join_history.completion.completed_at_ms') >= 0
                  )
              )
            THEN 0
            ELSE 1
         END = 1"
    };
}

macro_rules! owed_post_join_obligations_where {
    () => {
        "CASE
            WHEN instr(record, X'00') != 0
              OR COALESCE(json_valid(CAST(record AS TEXT)), 0) = 0 THEN 1
            WHEN json_type(CAST(record AS TEXT)) = 'object'
              AND json_type(CAST(record AS TEXT), '$.id') = 'array'
              AND json_type(CAST(record AS TEXT), '$.group_id') = 'array'
              AND json_type(CAST(record AS TEXT), '$.created_at') = 'integer'
              AND typeof(json_extract(CAST(record AS TEXT), '$.created_at')) = 'integer'
              AND json_extract(CAST(record AS TEXT), '$.created_at') >= 0
              AND json_type(CAST(record AS TEXT), '$.sampled_jitter_ms') = 'integer'
              AND typeof(json_extract(CAST(record AS TEXT), '$.sampled_jitter_ms')) = 'integer'
              AND json_extract(CAST(record AS TEXT), '$.sampled_jitter_ms') >= 0
              AND json_type(CAST(record AS TEXT), '$.attempt_count') = 'integer'
              AND json_extract(CAST(record AS TEXT), '$.attempt_count') BETWEEN 0 AND 4294967295
              AND json_type(CAST(record AS TEXT), '$.semantic_rearm_count') = 'integer'
              AND json_extract(CAST(record AS TEXT), '$.semantic_rearm_count') BETWEEN 0 AND 4294967295
              AND COALESCE(json_type(CAST(record AS TEXT), '$.overdue'), 'false') IN ('true', 'false')
              AND (COALESCE(json_type(CAST(record AS TEXT), '$.operational_target_at'), 'null') = 'null'
                   OR (json_type(CAST(record AS TEXT), '$.operational_target_at') = 'integer'
                       AND typeof(json_extract(CAST(record AS TEXT), '$.operational_target_at')) = 'integer'
                       AND json_extract(CAST(record AS TEXT), '$.operational_target_at') >= 0))
              AND (COALESCE(json_type(CAST(record AS TEXT), '$.eose_deadline_at'), 'null') = 'null'
                   OR (json_type(CAST(record AS TEXT), '$.eose_deadline_at') = 'integer'
                       AND typeof(json_extract(CAST(record AS TEXT), '$.eose_deadline_at')) = 'integer'
                       AND json_extract(CAST(record AS TEXT), '$.eose_deadline_at') >= 0))
              AND (COALESCE(json_type(CAST(record AS TEXT), '$.grace_until'), 'null') = 'null'
                   OR (json_type(CAST(record AS TEXT), '$.grace_until') = 'integer'
                       AND typeof(json_extract(CAST(record AS TEXT), '$.grace_until')) = 'integer'
                       AND json_extract(CAST(record AS TEXT), '$.grace_until') >= 0))
              AND (COALESCE(json_type(CAST(record AS TEXT), '$.quiet_since'), 'null') = 'null'
                   OR (json_type(CAST(record AS TEXT), '$.quiet_since') = 'integer'
                       AND typeof(json_extract(CAST(record AS TEXT), '$.quiet_since')) = 'integer'
                       AND json_extract(CAST(record AS TEXT), '$.quiet_since') >= 0))
              AND (COALESCE(json_type(CAST(record AS TEXT), '$.not_before'), 'null') = 'null'
                   OR (json_type(CAST(record AS TEXT), '$.not_before') = 'integer'
                       AND typeof(json_extract(CAST(record AS TEXT), '$.not_before')) = 'integer'
                       AND json_extract(CAST(record AS TEXT), '$.not_before') >= 0))
              AND COALESCE(json_type(CAST(record AS TEXT), '$.own_leaf_baseline_hash'), 'null')
                  IN ('null', 'array')
              AND COALESCE(json_type(CAST(record AS TEXT), '$.last_failure_code'), 'null')
                  IN ('null', 'text')
              AND (
                  (json_extract(CAST(record AS TEXT), '$.trigger') = 'post_join'
                   AND json_extract(CAST(record AS TEXT), '$.phase') IN (
                       'grace', 'quiet', 'jitter', 'overdue', 'paused',
                       'clock_skew_blocked', 'pending_publication', 'fanout',
                       'retry', 'superseded_by_convergence', 'complete', 'failed'
                   ))
                  OR (json_extract(CAST(record AS TEXT), '$.trigger') IN ('periodic', 'manual')
                      AND json_extract(CAST(record AS TEXT), '$.phase') IN (
                          'catch_up', 'eose_timeout', 'grace', 'quiet', 'jitter',
                          'overdue', 'paused', 'clock_skew_blocked',
                          'pending_publication', 'fanout', 'retry',
                          'superseded_by_convergence', 'complete', 'failed'
                      ))
              )
            THEN 0
            ELSE 1
         END = 1"
    };
}

impl SqliteAccountStorage {
    /// Group ids whose `cgka_group_maintenance` row holds an owed
    /// `post_join_history` fetch (`completion` is `None`) or whose
    /// `cgka_maintenance_obligations` row holds an open `PostJoin` obligation
    /// (`CatchUp` or `EoseTimeout`), plus any group whose row fails SQLite's
    /// top-level JSON structural check (NUL bytes, malformed JSON, non-object,
    /// unknown trigger/phase, or missing/wrong-typed required top-level fields)
    /// so callers still surface decode errors for eligible projected groups
    /// without decoding healthy unrelated rows. SQLite checks top-level field
    /// presence/types and exact signed-64-bit integer bounds rather than
    /// recursively validating byte-array elements or unrelated nested optional
    /// sub-structs.
    #[doc(hidden)]
    pub fn list_owed_post_join_group_ids(&self) -> StorageResult<Vec<GroupId>> {
        let connection = self.lock()?;
        let mut statement = connection
            .prepare_cached(concat!(
                "SELECT group_id FROM cgka_group_maintenance WHERE ",
                owed_post_join_maintenance_where!(),
                " UNION SELECT group_id FROM cgka_maintenance_obligations WHERE ",
                owed_post_join_obligations_where!(),
                " ORDER BY group_id",
            ))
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

    /// Whether `group_id` owes post-join work: a `cgka_group_maintenance` row
    /// with an incomplete `post_join_history` fetch, an open `PostJoin`
    /// obligation (`CatchUp`/`EoseTimeout`) in `cgka_maintenance_obligations`,
    /// or a structurally unreadable row on either table for `group_id`.
    ///
    /// Scoped to `group_id` via `cgka_group_maintenance`'s primary key and
    /// `cgka_maintenance_obligations_group_idx`, avoiding an account-wide scan.
    #[doc(hidden)]
    pub fn group_has_owed_post_join(&self, group_id: &GroupId) -> StorageResult<bool> {
        self.lock()?
            .query_row_cached(
                concat!(
                    "SELECT EXISTS(SELECT 1 FROM cgka_group_maintenance WHERE group_id = ?1 AND ",
                    owed_post_join_maintenance_where!(),
                    ") OR EXISTS(SELECT 1 FROM cgka_maintenance_obligations WHERE group_id = ?1 AND ",
                    owed_post_join_obligations_where!(),
                    ")",
                ),
                params![group_id.as_slice()],
                |row| row.get(0),
            )
            .storage()
    }

    /// The worker reads these records on almost every turn and they rarely
    /// change, while decoding the KeyPackages in one costs far more than
    /// comparing it. The comparison is with the row itself, so a rollback or
    /// another connection's write is never missed.
    fn decode_key_package_lifecycle(
        &self,
        ciphersuite: u16,
        record: &[u8],
    ) -> StorageResult<KeyPackageLifecycleState> {
        let mut last = self
            .last_key_package_lifecycles
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some((bytes, state)) = last.get(&ciphersuite)
            && bytes == record
        {
            return Ok(state.clone());
        }
        let state: KeyPackageLifecycleState = deserialize(record)?;
        last.insert(ciphersuite, (record.to_vec(), state.clone()));
        Ok(state)
    }
}

impl MaintenanceStorage for SqliteAccountStorage {
    fn key_package_lifecycle(
        &self,
        ciphersuite: u16,
    ) -> StorageResult<Option<KeyPackageLifecycleState>> {
        super::read_record(
            &*self.lock()?,
            "SELECT record FROM cgka_key_package_lifecycle WHERE ciphersuite = ?1",
            params![ciphersuite],
            |record| self.decode_key_package_lifecycle(ciphersuite, record),
        )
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
            out.push((suite, self.decode_key_package_lifecycle(suite, &bytes)?));
        }
        Ok(out)
    }

    fn put_key_package_lifecycle(
        &self,
        ciphersuite: u16,
        state: &KeyPackageLifecycleState,
    ) -> StorageResult<()> {
        let serialized = serialize(state)?;
        self.retry_write(|| {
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
        super::read_record(
            &*self.lock()?,
            "SELECT record FROM cgka_group_maintenance WHERE group_id = ?1",
            params![group_id.as_slice()],
            deserialize,
        )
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
            &record.group_id,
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
                &record.group_id,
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
            return self.retry_write(op);
        }
        let serialized = encode_transport_fanout(record)?;
        self.retry_write(|| {
            let conn = self.lock()?;
            upsert_transport_fanout_on_connection(&conn, record, &serialized, &schedule)
        })
    }

    fn transport_fanout(&self, id: &MessageId) -> StorageResult<Option<DurableTransportFanout>> {
        super::read_record(
            &*self.lock()?,
            "SELECT record FROM cgka_transport_fanout WHERE id = ?1",
            params![id.as_slice()],
            decode_transport_fanout,
        )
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
        let mut statement = conn
            .prepare_cached("SELECT id, record FROM cgka_transport_fanout WHERE id IN rarray(?1)")
            .storage()?;
        let rows = statement
            .query_map([super::message_id_array(ids)], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
            })
            .storage()?;
        for row in rows {
            let (id, record) = row.storage()?;
            records.insert(MessageId::new(id), decode_transport_fanout(&record)?);
        }
        Ok(records)
    }

    fn list_transport_fanouts(&self) -> StorageResult<Vec<DurableTransportFanout>> {
        self.list_records(
            "SELECT record FROM cgka_transport_fanout ORDER BY insert_order",
            [],
            decode_transport_fanout,
        )
    }

    fn list_group_transport_fanouts(&self) -> StorageResult<Vec<DurableTransportFanout>> {
        // `group_id` is a BLOB foreign key to `cgka_groups(id)`, so `>= x''`
        // seeks past NULL Welcome rows in `cgka_transport_fanout_group_idx`,
        // and `+insert_order` keeps SQLite off the full `insert_order` scan.
        self.list_records(
            "SELECT record FROM cgka_transport_fanout
                 WHERE group_id >= x'' ORDER BY +insert_order",
            [],
            decode_transport_fanout,
        )
    }

    fn list_transport_fanout_schedules(&self) -> StorageResult<Vec<TransportFanoutSchedule>> {
        self.list_records(
            "SELECT schedule FROM cgka_transport_fanout ORDER BY insert_order",
            [],
            deserialize,
        )
    }

    fn delete_transport_fanout(&self, id: &MessageId) -> StorageResult<()> {
        // When maintenance expires a delivered (`Processed`) Welcome's fanout
        // (e.g. a secondary inbox relay stayed down for the full retention
        // window), also strip dead `rewrap_material` from its `cgka_messages`
        // row in the same transaction.
        self.retry_write(|| {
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
        self.retry_write(|| {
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

impl SqliteAccountStorage {
    /// Whether any group owes post-join work: a post-join history fetch with
    /// no completion, or a post-join obligation still in catch-up or its EOSE
    /// timeout. One read over the stored records, so the account worker can
    /// check it without reading each group (mdk#2923).
    pub fn post_join_work_owed(&self) -> StorageResult<bool> {
        self.lock()?
            .query_row_cached(
                concat!(
                    "SELECT EXISTS(SELECT 1 FROM cgka_group_maintenance WHERE ",
                    owed_post_join_maintenance_where!(),
                    ") OR EXISTS(SELECT 1 FROM cgka_maintenance_obligations WHERE ",
                    owed_post_join_obligations_where!(),
                    ")",
                ),
                [],
                |row| row.get(0),
            )
            .storage()
    }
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
    store.retry_write(|| {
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
    group_id: &GroupId,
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
    store.retry_write(|| {
        store
            .lock()?
            .execute_cached(
                &sql,
                params![id.as_slice(), group_id.as_slice(), serialized],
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
    super::read_record(&*store.lock()?, &sql, params![id.as_slice()], deserialize)
}

fn list_ordered_records<T: serde::de::DeserializeOwned>(
    store: &SqliteAccountStorage,
    table: &str,
) -> StorageResult<Vec<T>> {
    store.list_records(
        &format!("SELECT record FROM {table} ORDER BY insert_order"),
        [],
        deserialize,
    )
}

fn list_ordered_records_for_group<T: serde::de::DeserializeOwned>(
    store: &SqliteAccountStorage,
    table: &str,
    group_id: &GroupId,
) -> StorageResult<Vec<T>> {
    let sql = format!("SELECT record FROM {table} WHERE group_id = ?1 ORDER BY insert_order");
    store.list_records(&sql, params![group_id.as_slice()], deserialize)
}

fn delete_by_id(
    store: &SqliteAccountStorage,
    table: &str,
    column: &str,
    id: &[u8],
) -> StorageResult<()> {
    let sql = format!("DELETE FROM {table} WHERE {column} = ?1");
    store.retry_write(|| {
        store.lock()?.execute_cached(&sql, params![id]).storage()?;
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::base::test_support::{gid, mid, sample_group};
    use crate::protocol::storage::write_contention::SharedDatabase;
    use cgka_traits::Timestamp;
    use cgka_traits::maintenance::{GroupMaintenanceState, MaintenancePhase, MaintenanceTrigger};
    use cgka_traits::storage::{GroupStorage, StorageProvider};

    use cgka_traits::maintenance::TransportFanoutAttemptState::{
        Accepted, AttemptedFailed, PolicyProhibited, Unattempted,
    };
    use cgka_traits::maintenance::{
        PostJoinHistoryFetch, PostJoinHistoryFetchCompletion, PostJoinHistoryFetchOutcome,
        TransportFanoutTarget,
    };
    use cgka_traits::message::MessageRecord;
    use cgka_traits::storage::{MessageStorage, OutboundFanoutStorage};
    use cgka_traits::transport::{TransportMessage, TransportSource};
    use cgka_traits::types::{EpochId, MemberId};
    use cgka_traits::{
        FanoutPendingKind, OutboundFanout, TransportEndpoint, TransportPublishRequest,
        TransportPublishTarget,
    };

    fn enrolled(group_id: GroupId) -> GroupMaintenanceState {
        GroupMaintenanceState {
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
        }
    }

    fn completed_fetch() -> PostJoinHistoryFetch {
        PostJoinHistoryFetch {
            obligation_id: mid(9),
            deadline_at: Some(Timestamp(14)),
            completion: Some(PostJoinHistoryFetchCompletion {
                outcome: PostJoinHistoryFetchOutcome::Fetched,
                completed_at_ms: 15_000,
            }),
        }
    }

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
        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        assert!(!store.post_join_work_owed().unwrap());

        let mut state = enrolled(gid(1));
        store.put_group_maintenance(&state).unwrap();
        assert!(!store.post_join_work_owed().unwrap(), "no fetch");
        state.post_join_history = Some(PostJoinHistoryFetch::new(mid(9)));
        store.put_group_maintenance(&state).unwrap();
        assert!(store.post_join_work_owed().unwrap(), "an owed fetch");
        state.post_join_history = Some(completed_fetch());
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

    /// A KeyPackage lifecycle read returns what the row holds, also after a
    /// rollback or another connection's write, and decodes it again only when
    /// it changed.
    #[test]
    fn a_key_package_lifecycle_is_decoded_again_only_when_its_row_changed() {
        let database = SharedDatabase::new();
        let (store, other) = (database.open(), database.open());
        let suite = cgka_traits::DEFAULT_CIPHERSUITE_ID;
        let slot = |id: &str| KeyPackageLifecycleState::slot_only(id.into());
        let read = || {
            let state = store.key_package_lifecycle(suite).unwrap().unwrap();
            let listed = store.list_key_package_lifecycles().unwrap();
            assert_eq!(listed, [(suite, state.clone())]);
            state.stable_slot_id
        };

        store
            .put_key_package_lifecycle(suite, &slot("first"))
            .unwrap();
        assert_eq!(read(), "first");
        store
            .with_transaction(|store| {
                store.put_key_package_lifecycle(suite, &slot("rolled back"))?;
                assert_eq!(read(), "rolled back");
                Err::<(), _>(StorageError::Backend("roll back".into()))
            })
            .unwrap_err();
        assert_eq!(read(), "first");
        other
            .put_key_package_lifecycle(suite, &slot("other"))
            .unwrap();
        assert_eq!(read(), "other");

        // The row stays as it is, so the reads return the kept value.
        let mut last = store.last_key_package_lifecycles.lock().unwrap();
        last.get_mut(&suite).unwrap().1 = slot("kept");
        drop(last);
        assert_eq!(read(), "kept");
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
            last_own_leaf_rotation_at: Some(Timestamp(11)),
            next_periodic_rotation_at: Some(Timestamp(12)),
            leaf_refresh_due_at: Some(Timestamp(13)),
            post_join_history: Some(completed_fetch()),
            ..enrolled(gid(1))
        };
        store.put_group_maintenance(&state).unwrap();
        let obligation = MaintenanceObligation {
            trigger: MaintenanceTrigger::PostJoin,
            operational_target_at: Some(Timestamp(20)),
            quiet_since: Some(Timestamp(11)),
            own_leaf_baseline_hash: Some(vec![4, 5, 6]),
            sampled_jitter_ms: 7,
            not_before: Some(Timestamp(12)),
            ..obligation(mid(9))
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

    #[test]
    fn list_owed_post_join_group_ids_filters_to_incomplete_post_join_fetches() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        for group in 1..=21 {
            store.put_group(&sample_group(gid(group), 0, 0)).unwrap();
        }
        store
            .put_group_maintenance(&GroupMaintenanceState {
                post_join_history: None,
                ..enrolled(gid(1))
            })
            .unwrap();
        store
            .put_group_maintenance(&GroupMaintenanceState {
                post_join_history: Some(PostJoinHistoryFetch::new(mid(2))),
                ..enrolled(gid(2))
            })
            .unwrap();
        store
            .put_group_maintenance(&GroupMaintenanceState {
                post_join_history: Some(completed_fetch()),
                ..enrolled(gid(3))
            })
            .unwrap();
        // Row 4: non-JSON blob bytes must be returned so callers still surface
        // decode errors without SQLite failing on `json_type`.
        store
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO cgka_group_maintenance (group_id, record) VALUES (?1, ?2)",
                params![gid(4).as_slice(), b"\xff\x00not-json".as_slice()],
            )
            .unwrap();
        // Rows 5-19 exercise `cgka_maintenance_obligations` and structural
        // validation on both tables: only open PostJoin obligations (CatchUp /
        // EoseTimeout) and structurally unreadable/malformed rows become
        // candidates; valid unrelated triggers and post-EOSE phases are skipped.
        store
            .put_maintenance_obligation(&MaintenanceObligation {
                group_id: gid(5),
                trigger: MaintenanceTrigger::PostJoin,
                phase: MaintenancePhase::CatchUp,
                ..obligation(mid(5))
            })
            .unwrap();
        store
            .put_maintenance_obligation(&MaintenanceObligation {
                group_id: gid(6),
                trigger: MaintenanceTrigger::PostJoin,
                phase: MaintenancePhase::EoseTimeout,
                ..obligation(mid(6))
            })
            .unwrap();
        store
            .put_maintenance_obligation(&MaintenanceObligation {
                group_id: gid(7),
                trigger: MaintenanceTrigger::PostJoin,
                phase: MaintenancePhase::Grace,
                ..obligation(mid(7))
            })
            .unwrap();
        store
            .put_maintenance_obligation(&MaintenanceObligation {
                group_id: gid(8),
                trigger: MaintenanceTrigger::Periodic,
                phase: MaintenancePhase::CatchUp,
                ..obligation(mid(8))
            })
            .unwrap();
        store
            .put_maintenance_obligation(&MaintenanceObligation {
                group_id: gid(9),
                trigger: MaintenanceTrigger::Manual,
                phase: MaintenancePhase::Quiet,
                ..obligation(mid(9))
            })
            .unwrap();
        store
            .put_maintenance_obligation(&MaintenanceObligation {
                group_id: gid(13),
                trigger: MaintenanceTrigger::PostJoin,
                phase: MaintenancePhase::Complete,
                ..obligation(mid(13))
            })
            .unwrap();
        {
            let conn = store.lock().unwrap();
            // Row 10: corrupt non-JSON bytes in cgka_maintenance_obligations.
            conn.execute(
                "INSERT INTO cgka_maintenance_obligations (id, group_id, insert_order, record)
                 VALUES (?1, ?2, 100, ?3)",
                params![
                    mid(10).as_slice(),
                    gid(10).as_slice(),
                    b"\xff\x00not-json".as_slice()
                ],
            )
            .unwrap();
            // Row 11: valid JSON with an unknown PostJoin phase.
            conn.execute(
                "INSERT INTO cgka_maintenance_obligations (id, group_id, insert_order, record)
                 VALUES (?1, ?2, 101, ?3)",
                params![
                    mid(11).as_slice(),
                    gid(11).as_slice(),
                    br#"{"trigger":"post_join","phase":"bogus"}"#.as_slice()
                ],
            )
            .unwrap();
            // Row 12: valid JSON with an unknown trigger.
            conn.execute(
                "INSERT INTO cgka_maintenance_obligations (id, group_id, insert_order, record)
                 VALUES (?1, ?2, 102, ?3)",
                params![
                    mid(12).as_slice(),
                    gid(12).as_slice(),
                    br#"{"trigger":"unknown","phase":"quiet"}"#.as_slice()
                ],
            )
            .unwrap();
            // Row 14: PostJoin tagged `complete` but missing required fields
            // must still be selected so the decoder surfaces the decode error.
            conn.execute(
                "INSERT INTO cgka_maintenance_obligations (id, group_id, insert_order, record)
                 VALUES (?1, ?2, 103, ?3)",
                params![
                    mid(14).as_slice(),
                    gid(14).as_slice(),
                    br#"{"trigger":"post_join","phase":"complete"}"#.as_slice()
                ],
            )
            .unwrap();
            // Row 15: Periodic obligation missing required fields.
            conn.execute(
                "INSERT INTO cgka_maintenance_obligations (id, group_id, insert_order, record)
                 VALUES (?1, ?2, 104, ?3)",
                params![
                    mid(15).as_slice(),
                    gid(15).as_slice(),
                    br#"{"trigger":"periodic","phase":"quiet"}"#.as_slice()
                ],
            )
            .unwrap();
            // Row 16: JSON `null` in cgka_maintenance_obligations is unreadable
            // for `MaintenanceObligation`.
            conn.execute(
                "INSERT INTO cgka_maintenance_obligations (id, group_id, insert_order, record)
                 VALUES (?1, ?2, 105, ?3)",
                params![mid(16).as_slice(), gid(16).as_slice(), b"null".as_slice()],
            )
            .unwrap();
            // Row 17: PostJoin complete obligation with invalid negative attempt_count.
            conn.execute(
                "INSERT INTO cgka_maintenance_obligations (id, group_id, insert_order, record)
                 VALUES (?1, ?2, 106, ?3)",
                params![
                    mid(17).as_slice(),
                    gid(17).as_slice(),
                    br#"{"id":[17],"group_id":[17],"trigger":"post_join","phase":"complete","created_at":10,"sampled_jitter_ms":0,"attempt_count":-1,"semantic_rearm_count":0}"#.as_slice()
                ],
            )
            .unwrap();
            // Row 18: cgka_group_maintenance missing required top-level fields.
            conn.execute(
                "INSERT INTO cgka_group_maintenance (group_id, record) VALUES (?1, ?2)",
                params![
                    gid(18).as_slice(),
                    br#"{"post_join_history":null}"#.as_slice()
                ],
            )
            .unwrap();
            // Row 19: cgka_group_maintenance with completion object missing
            // required `outcome` and `completed_at_ms`.
            conn.execute(
                "INSERT INTO cgka_group_maintenance (group_id, record) VALUES (?1, ?2)",
                params![
                    gid(19).as_slice(),
                    br#"{"group_id":[19],"periodic_enrolled":true,"post_join_history":{"obligation_id":[19],"completion":{}}}"#.as_slice()
                ],
            )
            .unwrap();
            // Row 20: PostJoin complete obligation with u64-overflowing
            // `sampled_jitter_ms` (`u64::MAX + 1`). SQLite's `json_type` still
            // reports `'integer'`, while `typeof(json_extract(...))` widens to
            // `'real'`, so the row must stay selected and surface the Rust
            // decode error.
            conn.execute(
                "INSERT INTO cgka_maintenance_obligations (id, group_id, insert_order, record)
                 VALUES (?1, ?2, 107, ?3)",
                params![
                    mid(20).as_slice(),
                    gid(20).as_slice(),
                    br#"{"id":[20],"group_id":[20],"trigger":"post_join","phase":"complete","created_at":10,"sampled_jitter_ms":18446744073709551616,"attempt_count":0,"semantic_rearm_count":0}"#.as_slice()
                ],
            )
            .unwrap();
            // Row 21: cgka_group_maintenance completed fetch with
            // u64-overflowing `completed_at_ms` (`u64::MAX + 1`).
            conn.execute(
                "INSERT INTO cgka_group_maintenance (group_id, record) VALUES (?1, ?2)",
                params![
                    gid(21).as_slice(),
                    br#"{"group_id":[21],"periodic_enrolled":true,"post_join_history":{"obligation_id":[21],"completion":{"outcome":"fetched","completed_at_ms":18446744073709551616}}}"#.as_slice()
                ],
            )
            .unwrap();
        }

        let expected = vec![
            gid(2),
            gid(4),
            gid(5),
            gid(6),
            gid(10),
            gid(11),
            gid(12),
            gid(14),
            gid(15),
            gid(16),
            gid(17),
            gid(18),
            gid(19),
            gid(20),
            gid(21),
        ];
        assert_eq!(store.list_owed_post_join_group_ids().unwrap(), expected);
        for group in 1..=21 {
            let group_id = gid(group);
            assert_eq!(
                store.group_has_owed_post_join(&group_id).unwrap(),
                expected.contains(&group_id),
                "group_has_owed_post_join parity mismatch for group {group}"
            );
        }
        assert!(
            !store.group_has_owed_post_join(&gid(22)).unwrap(),
            "absent group must report no owed post-join work"
        );
        assert!(
            store.post_join_work_owed().unwrap(),
            "post_join_work_owed must not error on unreadable obligation blobs"
        );
    }

    enum Destination {
        Group(u8),
        Inbox(u8),
    }

    fn fanout(
        id: u8,
        destination: Destination,
        payload: Vec<u8>,
        created_at: u64,
        bounded_until: u64,
        targets: Vec<TransportFanoutTarget>,
    ) -> DurableTransportFanout {
        let endpoints = targets
            .iter()
            .map(|target| target.endpoint.clone())
            .collect();
        let (group_id, envelope, target) = match destination {
            Destination::Group(route) => (
                Some(gid(1)),
                TransportEnvelope::GroupMessage {
                    transport_group_id: vec![route; 32],
                },
                TransportPublishTarget::Group {
                    group_id: gid(1),
                    transport_group_id: vec![route; 32],
                    endpoints,
                },
            ),
            Destination::Inbox(recipient) => {
                let recipient = MemberId::new(vec![recipient; 32]);
                (
                    None,
                    TransportEnvelope::Welcome {
                        recipient: recipient.clone(),
                    },
                    TransportPublishTarget::Inbox {
                        recipient,
                        endpoints,
                    },
                )
            }
        };
        DurableTransportFanout {
            id: mid(id),
            group_id,
            evolution_id: None,
            exact_message: TransportMessage {
                id: mid(id),
                payload,
                timestamp: Timestamp(created_at),
                causal_deps: Vec::new(),
                source: TransportSource("nostr".into()),
                envelope,
            },
            pow_message: None,
            target,
            targets,
            required_acks: 1,
            evolution_confirmed: false,
            possible_exposure: false,
            created_at: Timestamp(created_at),
            bounded_until: Some(Timestamp(bounded_until)),
        }
    }

    fn target(url: &str, state: TransportFanoutAttemptState) -> TransportFanoutTarget {
        TransportFanoutTarget {
            endpoint: TransportEndpoint(url.into()),
            state,
            attempt_count: 1,
            last_attempt_at: Some(Timestamp(105)),
            failure_code: None,
        }
    }

    fn sent_welcome(message: &TransportMessage, rewrap: Vec<u8>) -> MessageRecord {
        MessageRecord {
            id: message.id.clone(),
            group_id: gid(1),
            epoch: EpochId(0),
            state: MessageState::Sent,
            payload: StoredMessagePayload::outbound_welcome(message.clone(), None, None, None)
                .with_rewrap_material(Some(rewrap))
                .encode()
                .unwrap(),
            deferred_peel: None,
        }
    }

    fn has_rewrap_material(store: &SqliteAccountStorage, id: u8) -> bool {
        StoredMessagePayload::decode(&store.get_message(&mid(id)).unwrap().payload)
            .unwrap()
            .welcome_rewrap_material()
            .is_some()
    }

    fn stage_commit(id: u8, welcome_msgs: Vec<TransportMessage>) -> OutboundFanout {
        OutboundFanout::stage_with_post_confirmation_welcomes(
            TransportPublishRequest {
                account_id: MemberId::new(vec![0xA1; 32]),
                message: TransportMessage {
                    id: mid(id),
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
        .unwrap()
    }

    /// The group listing leaves out fanouts that belong to no group (a
    /// Welcome's), and the schedule listing gives every fanout's retry facts
    /// as last written, both in the full listing's order (mdk#3952).
    #[test]
    fn group_and_schedule_listings_follow_the_stored_fanouts() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        let endpoint = TransportEndpoint("wss://relay.example".into());
        let schedule_target = |state, attempt_count| TransportFanoutTarget {
            endpoint: endpoint.clone(),
            state,
            attempt_count,
            last_attempt_at: Some(Timestamp(20)),
            failure_code: None,
        };
        let make_fanout = |id, destination| {
            fanout(
                id,
                destination,
                vec![9; 1_024],
                10,
                100,
                vec![schedule_target(Unattempted, 0)],
            )
        };
        let mut welcome = make_fanout(1, Destination::Inbox(7));
        let message = make_fanout(2, Destination::Group(3));
        store.put_transport_fanout(&welcome).unwrap();
        store.put_transport_fanout(&message).unwrap();
        welcome.targets = vec![schedule_target(AttemptedFailed, 1)];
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
                    targets: vec![schedule_target(AttemptedFailed, 1)],
                    bounded_until: Some(Timestamp(200)),
                },
                TransportFanoutSchedule {
                    id: mid(2),
                    evolution_id: None,
                    evolution_confirmed: false,
                    targets: vec![TransportFanoutTarget {
                        endpoint,
                        state: Unattempted,
                        attempt_count: 0,
                        last_attempt_at: Some(Timestamp(20)),
                        failure_code: None,
                    }],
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
        use std::collections::HashSet;

        let store = SqliteAccountStorage::in_memory().unwrap();
        for n in 1u8..=4u8 {
            store.put_group(&sample_group(gid(n), 0, 0)).unwrap();
        }

        // Row 1: normal maintenance row (no ReInit staging).
        let base_state = |id| enrolled(gid(id));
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
        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();

        let legacy_group_fanout = DurableTransportFanout {
            evolution_id: Some(mid(10)),
            ..fanout(
                1,
                Destination::Group(0x33),
                vec![0x41; 2_048],
                10,
                100,
                vec![TransportFanoutTarget {
                    endpoint: TransportEndpoint("wss://group.example".into()),
                    state: Unattempted,
                    attempt_count: 0,
                    last_attempt_at: None,
                    failure_code: None,
                }],
            )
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

        let binary_welcome_fanout = fanout(
            2,
            Destination::Inbox(0x77),
            vec![0x42; 4_096],
            20,
            200,
            vec![TransportFanoutTarget {
                last_attempt_at: Some(Timestamp(25)),
                failure_code: Some("timeout".into()),
                ..target("wss://inbox.example", AttemptedFailed)
            }],
        );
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
        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();

        let make_welcome = |id: u8, len: usize, targets| {
            let mut welcome = fanout(
                id,
                Destination::Inbox(0xAA),
                vec![b'W'; len],
                100,
                86_500,
                targets,
            );
            welcome.pow_message = Some(TransportMessage {
                id: mid(id.wrapping_add(100)),
                payload: vec![b'P'; len],
                ..welcome.exact_message.clone()
            });
            let record = sent_welcome(&welcome.exact_message, vec![0xCC; len]);
            (welcome, record)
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
        let (fanout_one, msg_one) =
            make_welcome(1, 64_000, vec![target("wss://inbox-1.example", Accepted)]);
        store.put_message(&msg_one).unwrap();
        store.put_transport_fanout(&fanout_one).unwrap();
        assert_eq!(
            store.transport_fanout(&mid(1)).unwrap(),
            Some(fanout_one.clone())
        );
        assert!(
            has_rewrap_material(&store, 1),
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
                target("wss://primary.example", Accepted),
                target("wss://secondary.example", AttemptedFailed),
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
            has_rewrap_material(&store, 2),
            "secondary catch-up must keep rewrap_material for PoW retries"
        );

        // Pass 2: secondary accepts -> put_transport_fanout sees Processed and compacts immediately.
        fanout_two.targets[1].state = Accepted;
        store.put_transport_fanout(&fanout_two).unwrap();
        assert!(raw_fanout_len(&mid(2)) < 512);
        let compacted_two = store.transport_fanout(&mid(2)).unwrap().unwrap();
        assert!(compacted_two.exact_message.payload.is_empty());
        assert!(compacted_two.pow_message.is_none());
        assert_eq!(compacted_two.targets, fanout_two.targets);
        assert!(!has_rewrap_material(&store, 2));

        // 3. PolicyProhibited is terminal alongside Accepted when required_acks is met.
        let (fanout_three, msg_three) = make_welcome(
            3,
            32_000,
            vec![
                target("wss://ok.example", Accepted),
                target("wss://prohibited.example", PolicyProhibited),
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
                target("wss://ok.example", Accepted),
                target("wss://down-forever.example", AttemptedFailed),
            ],
        );
        store.put_message(&msg_expired_sec).unwrap();
        store.put_transport_fanout(&fanout_expired_sec).unwrap();
        store
            .update_message_state(&mid(8), MessageState::Processed)
            .unwrap();
        assert!(
            has_rewrap_material(&store, 8),
            "secondary retry window keeps rewrap_material until fanout settles or expires"
        );
        store.delete_transport_fanout(&mid(8)).unwrap();
        assert!(store.transport_fanout(&mid(8)).unwrap().is_none());
        assert!(
            !has_rewrap_material(&store, 8),
            "deleting an expired Processed Welcome fanout strips dead rewrap_material"
        );

        // 4. Unmet Welcome, standalone fanout (no message row), and evolution commits never compact.
        let (fanout_standalone, _) =
            make_welcome(4, 16_000, vec![target("wss://inbox-4.example", Accepted)]);
        store.put_transport_fanout(&fanout_standalone).unwrap();
        assert_eq!(
            store.transport_fanout(&mid(4)).unwrap(),
            Some(fanout_standalone)
        );

        let evolution_fanout = DurableTransportFanout {
            evolution_id: Some(mid(50)),
            evolution_confirmed: true,
            ..fanout(
                5,
                Destination::Group(0x33),
                vec![0xEE; 16_000],
                100,
                86_500,
                vec![target("wss://group.example", Accepted)],
            )
        };
        store.put_transport_fanout(&evolution_fanout).unwrap();
        assert_eq!(
            store.transport_fanout(&mid(5)).unwrap(),
            Some(evolution_fanout)
        );

        // 5. While an `OutboundFanout` in `cgka_outbound_fanout` still lists a Welcome in
        //    `pending_post_confirmation_welcomes`, marking that Welcome Processed must keep its
        //    full `exact_message` until the parent commit clears or deletes the reference.
        for release_via_delete in [false, true] {
            let welcome_id_byte = if release_via_delete { 7 } else { 6 };
            let commit_id_byte = if release_via_delete { 61 } else { 60 };
            let (welcome_fanout, welcome_msg) = make_welcome(
                welcome_id_byte,
                32_000,
                vec![target("wss://inbox-ref.example", Accepted)],
            );
            store.put_message(&welcome_msg).unwrap();
            store.put_transport_fanout(&welcome_fanout).unwrap();

            let mut commit_outbound =
                stage_commit(commit_id_byte, vec![welcome_fanout.exact_message.clone()]);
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
            assert!(!has_rewrap_material(&store, welcome_id_byte));
        }
    }

    #[test]
    fn settled_and_released_50_post_confirmation_welcomes_never_scan_outbound_fanout_records() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        let welcome_count = 50_u8;
        let mut welcome_msgs = Vec::with_capacity(usize::from(welcome_count));
        for i in 1..=welcome_count {
            let fanout = fanout(
                i,
                Destination::Inbox(i),
                vec![i; 4_096],
                100,
                86_500,
                vec![target("wss://inbox.example", Accepted)],
            );
            let record = sent_welcome(&fanout.exact_message, vec![0xBB; 2_048]);
            store.put_message(&record).unwrap();
            store.put_transport_fanout(&fanout).unwrap();
            welcome_msgs.push(fanout.exact_message);
        }

        let mut commit = stage_commit(200, welcome_msgs);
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
            assert!(!has_rewrap_material(&store, i));
        }
    }

    #[test]
    fn list_owed_post_join_group_ids_matches_rust_predicate_for_all_trigger_phase_pairs() {
        let triggers = [
            MaintenanceTrigger::PostJoin,
            MaintenanceTrigger::Periodic,
            MaintenanceTrigger::Manual,
        ];
        let phases = [
            MaintenancePhase::CatchUp,
            MaintenancePhase::EoseTimeout,
            MaintenancePhase::Grace,
            MaintenancePhase::Quiet,
            MaintenancePhase::Jitter,
            MaintenancePhase::Overdue,
            MaintenancePhase::Paused,
            MaintenancePhase::ClockSkewBlocked,
            MaintenancePhase::PendingPublication,
            MaintenancePhase::Fanout,
            MaintenancePhase::Retry,
            MaintenancePhase::SupersededByConvergence,
            MaintenancePhase::Complete,
            MaintenancePhase::Failed,
        ];
        for (idx, (&trigger, &phase)) in triggers
            .iter()
            .flat_map(|t| phases.iter().map(move |p| (t, p)))
            .enumerate()
        {
            // Exhaustive matches so adding any enum variant fails to compile
            // until the SQL allowlist and this parity test are updated.
            let trigger_is_post_join = match trigger {
                MaintenanceTrigger::PostJoin => true,
                MaintenanceTrigger::Periodic | MaintenanceTrigger::Manual => false,
            };
            let phase_is_post_join_fetch = match phase {
                MaintenancePhase::CatchUp | MaintenancePhase::EoseTimeout => true,
                MaintenancePhase::Grace
                | MaintenancePhase::Quiet
                | MaintenancePhase::Jitter
                | MaintenancePhase::Overdue
                | MaintenancePhase::Paused
                | MaintenancePhase::ClockSkewBlocked
                | MaintenancePhase::PendingPublication
                | MaintenancePhase::Fanout
                | MaintenancePhase::Retry
                | MaintenancePhase::SupersededByConvergence
                | MaintenancePhase::Complete
                | MaintenancePhase::Failed => false,
            };
            let expected = trigger_is_post_join && phase_is_post_join_fetch;

            let store = SqliteAccountStorage::in_memory().unwrap();
            let group_id = gid(u8::try_from(idx + 1).unwrap());
            store
                .put_group(&sample_group(group_id.clone(), 0, 0))
                .unwrap();
            store
                .put_maintenance_obligation(&MaintenanceObligation {
                    group_id: group_id.clone(),
                    trigger,
                    phase,
                    created_at: Timestamp(100),
                    ..obligation(mid(u8::try_from(idx + 1).unwrap()))
                })
                .unwrap();
            assert_eq!(
                store.list_owed_post_join_group_ids().unwrap(),
                if expected {
                    vec![group_id.clone()]
                } else {
                    Vec::new()
                },
                "list_owed_post_join_group_ids drift for ({trigger:?}, {phase:?})"
            );
            assert_eq!(
                store.group_has_owed_post_join(&group_id).unwrap(),
                expected,
                "group_has_owed_post_join drift for ({trigger:?}, {phase:?})"
            );
        }
    }
}

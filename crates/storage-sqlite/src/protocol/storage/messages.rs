use super::snapshots;
use crate::base::connection::CachedSql;
use crate::base::connection::retry_on_busy;
use crate::{
    SqliteAccountStorage, SqliteResultExt, deserialize, epoch_to_i64, i64_to_u64,
    message_state_from_i64, message_state_to_i64, serialize, u64_to_i64, unix_now_seconds_i64,
};
use cgka_traits::engine::GroupEvent;
use cgka_traits::message::{
    DeferredMessageMetadata, DeferredPeelLifecycle, MessageRecord, MessageState,
    StoredMessagePayload,
};
use cgka_traits::storage::{
    GroupStateCheckpointRef, HydrationMessages, MessageStorage, OpenMlsContentFilter, StorageError,
    StorageResult,
};
use cgka_traits::types::{EpochId, GroupId, MessageId};
use openmls::prelude::tls_codec::Deserialize as _;
use openmls::prelude::{ContentType, MlsMessageBodyIn, MlsMessageIn, ProtocolMessage};
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use sha2::{Digest, Sha256};

const INGRESS_DEDUP_MARKER_CAPACITY: i64 = 4_096;
const RELEASED_TRANSPORT_RECEIPT_CAPACITY: i64 = 8_192;
const NORMALIZED_MESSAGE_STORAGE_FORMAT: i64 = 2;
const MESSAGE_FORMAT_PROMOTION_BATCH_MAX: usize = 256;

const MESSAGE_COLUMNS: &str =
    "id, group_id, epoch, state, storage_format, record, payload, deferred_peel";

const DEFERRED_MESSAGE_METADATA_SAME_EPOCH_SQL: &str =
    "SELECT insert_order, id, group_id, epoch, storage_format,
                    CASE WHEN storage_format = 1 THEN record END,
                    CASE WHEN typeof(payload) = 'blob' THEN length(payload) END,
                    deferred_peel
             FROM cgka_messages
             WHERE group_id = ?1 AND state = ?2 AND epoch = ?3 AND insert_order > ?4
             ORDER BY insert_order
             LIMIT ?5";

const DEFERRED_MESSAGE_METADATA_NEXT_EPOCH_SQL: &str =
    "SELECT insert_order, id, group_id, epoch, storage_format,
                    CASE WHEN storage_format = 1 THEN record END,
                    CASE WHEN typeof(payload) = 'blob' THEN length(payload) END,
                    deferred_peel
             FROM cgka_messages
             WHERE group_id = ?1 AND state = ?2 AND epoch > ?3
             ORDER BY epoch, insert_order
             LIMIT ?4";

// `openmls_content` values: what a row's payload carries, derived on every
// write so convergence listings can filter in SQL (`OpenMlsContentFilter`).
/// Written before migration 0111 and not derived yet; always listed.
const OPENMLS_CONTENT_PENDING: i64 = -1;
/// No OpenMLS wire message in the payload.
const OPENMLS_CONTENT_NONE: i64 = 0;
const OPENMLS_CONTENT_COMMIT: i64 = 1;
const OPENMLS_CONTENT_PROPOSAL: i64 = 2;
const OPENMLS_CONTENT_APPLICATION: i64 = 3;
/// OpenMLS wire bytes this backend cannot classify; always listed.
const OPENMLS_CONTENT_UNCLASSIFIED: i64 = 4;

type MessageColumns = (
    Vec<u8>,
    Vec<u8>,
    i64,
    i64,
    i64,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MessageFormatPromotionProgress {
    pub promoted: usize,
    pub has_more: bool,
}

/// Logical blob/value sizes used by the storage-format benchmark rail.
///
/// This excludes SQLite page overhead; the startup-scaling harness reports
/// the complete database-file footprint separately.
#[cfg(feature = "storage-format-benchmarks")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StorageFormatBenchSizes {
    pub message_value_bytes: u64,
    pub largest_snapshot_bytes: u64,
}

impl SqliteAccountStorage {
    /// Retire stale host receipts and durably arm backfill before acknowledging
    /// release evidence. Every journaled id is retired and returned. The caller
    /// must remove returned ids from its in-memory seen ring synchronously,
    /// before its next checkpoint or duplicate check.
    /// A process death after commit is safe: both disk receipt stores are already
    /// clean and backfill intent survives. An interrupted engine effects batch
    /// needs no special handling because the release journal is authoritative.
    pub fn consume_released_transport_receipts(&self) -> StorageResult<Vec<MessageId>> {
        // Avoid a write transaction on the ordinary no-release hot path.
        if !self
            .lock()?
            .query_row_cached(
                "SELECT EXISTS(SELECT 1 FROM cgka_released_transport_receipts)",
                [],
                |row| row.get::<_, bool>(0),
            )
            .storage()?
        {
            return Ok(Vec::new());
        }
        let consume = || {
            let conn = self.lock()?;
            let ids = conn
                .prepare_cached("SELECT id FROM cgka_released_transport_receipts ORDER BY id")
                .storage()?
                .query_map([], |row| row.get::<_, Vec<u8>>(0))
                .storage()?
                .collect::<Result<Vec<_>, _>>()
                .storage()?;
            crate::cross::release::retire_released_transport_receipts(&conn)?;
            // Every release arms its group's epoch gap, except a row that 0.18
            // or 0.19 left with `stall_evidence = 0`: traffic that may predate
            // this copy's Welcome (mdk#3536).
            let groups = conn
                .prepare_cached(
                    "SELECT group_id, MAX(epoch) FROM cgka_released_transport_receipts
                 WHERE stall_evidence = 1 GROUP BY group_id",
                )
                .storage()?
                .query_map([], |row| {
                    Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?))
                })
                .storage()?
                .collect::<Result<Vec<_>, _>>()
                .storage()?;
            for (group_id, epoch) in groups {
                crate::cross::release::arm_released_epoch(
                    &conn,
                    &group_id,
                    epoch,
                    unix_now_seconds_i64(),
                )?;
            }
            conn.execute_cached("DELETE FROM cgka_released_transport_receipts", [])
                .storage()?;
            Ok(ids.into_iter().map(MessageId::new).collect())
        };
        retry_on_busy(|| self.connection.with_transaction(consume))
    }

    /// Read aggregate value sizes without returning any stored content.
    #[cfg(feature = "storage-format-benchmarks")]
    pub fn storage_format_bench_sizes(
        &self,
        group_id: &GroupId,
        message_id: &MessageId,
    ) -> StorageResult<StorageFormatBenchSizes> {
        let conn = self.lock()?;
        let message_value_bytes = conn
            .query_row_cached(
                "SELECT length(id) + length(group_id) + coalesce(length(payload), 0) +
                        coalesce(length(record), 0) + coalesce(length(deferred_peel), 0)
                 FROM cgka_messages WHERE id = ?1",
                params![message_id.as_slice()],
                |row| row.get::<_, i64>(0),
            )
            .optional()
            .storage()?
            .ok_or(StorageError::NotFound)?;
        let largest_snapshot_bytes = conn
            .query_row_cached(
                "SELECT max(length(snapshot)) FROM cgka_group_snapshots WHERE group_id = ?1",
                params![group_id.as_slice()],
                |row| row.get::<_, Option<i64>>(0),
            )
            .storage()?
            .ok_or_else(|| StorageError::SnapshotMissing("benchmark-size-anchor".into()))?;
        Ok(StorageFormatBenchSizes {
            message_value_bytes: u64::try_from(message_value_bytes).map_err(|error| {
                StorageError::Backend(format!("invalid message benchmark size: {error}"))
            })?,
            largest_snapshot_bytes: u64::try_from(largest_snapshot_bytes).map_err(|error| {
                StorageError::Backend(format!("invalid snapshot benchmark size: {error}"))
            })?,
        })
    }

    /// Bring at most `limit` message rows up to the current row format:
    /// legacy format-1 rows are promoted to normalized format 2, and rows
    /// written before migration 0111 gain their derived OpenMLS content
    /// columns (only those columns are written for them).
    ///
    /// The bounded batch is atomic and idempotent. A malformed row rolls the
    /// whole batch back, so a caller never observes a skipped or half-promoted
    /// prefix. Hosts may schedule repeated batches away from session-open
    /// latency; this method emits no identifiers or payload data.
    pub fn promote_legacy_message_rows(
        &self,
        limit: usize,
    ) -> StorageResult<MessageFormatPromotionProgress> {
        if limit == 0 || limit > MESSAGE_FORMAT_PROMOTION_BATCH_MAX {
            return Err(StorageError::Backend(format!(
                "message format promotion batch must be between 1 and {MESSAGE_FORMAT_PROMOTION_BATCH_MAX}"
            )));
        }
        retry_on_busy(|| {
            let mut conn = self.lock()?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .storage()?;
            // Every format-1 row predates migration 0111, so the rows still
            // missing their OpenMLS content are a superset of the legacy ones.
            let rows = {
                let mut statement = tx
                    .prepare_cached(&format!(
                        "SELECT {MESSAGE_COLUMNS} FROM cgka_messages
                         WHERE openmls_content = {OPENMLS_CONTENT_PENDING}
                         ORDER BY insert_order
                         LIMIT ?1"
                    ))
                    .storage()?;
                statement
                    .query_map(
                        params![i64::try_from(limit).unwrap_or(i64::MAX)],
                        message_columns,
                    )
                    .storage()?
                    .collect::<Result<Vec<_>, _>>()
                    .storage()?
            };
            let promoted = rows.len();
            if promoted > 0 {
                self.connection.note_cgka_message_write();
            }
            #[cfg(test)]
            let mut promoted_so_far = 0;
            for columns in rows {
                if columns.4 == NORMALIZED_MESSAGE_STORAGE_FORMAT {
                    let (openmls_content, openmls_epoch) =
                        openmls_content_columns(columns.6.as_deref().unwrap_or_default());
                    tx.execute_cached(
                        "UPDATE cgka_messages SET openmls_content = ?1, openmls_epoch = ?2
                         WHERE id = ?3",
                        params![openmls_content, openmls_epoch, columns.0],
                    )
                    .storage()?;
                } else {
                    let record = decode_message_columns(columns)?;
                    put_message_on_connection(&tx, None, &record)?;
                }
                #[cfg(test)]
                {
                    promoted_so_far += 1;
                    promotion_crash_pause(promoted_so_far);
                }
            }
            let has_more = tx
                .query_row_cached(
                    &format!(
                        "SELECT EXISTS(
                            SELECT 1 FROM cgka_messages
                            WHERE openmls_content = {OPENMLS_CONTENT_PENDING}
                         )"
                    ),
                    [],
                    |row| row.get(0),
                )
                .storage()?;
            tx.commit().storage()?;
            Ok(MessageFormatPromotionProgress { promoted, has_more })
        })
    }
}

#[cfg(test)]
#[expect(
    clippy::disallowed_methods,
    reason = "test fixtures create files, directories and sockets under temporary directories"
)]
fn promotion_crash_pause(promoted: usize) {
    let expected = promoted.to_string();
    if std::env::var("MDK_STORAGE_TEST_PROMOTION_CRASH_AFTER").as_deref() != Ok(expected.as_str()) {
        return;
    }
    let ready = std::env::var_os("MDK_STORAGE_TEST_CRASH_READY_FILE")
        .expect("promotion crash ready-file path");
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(ready)
        .expect("create promotion crash ready file");
    loop {
        std::thread::park();
    }
}

impl SqliteAccountStorage {
    /// Test fixtures: play the app whose checkpoint has projected these
    /// outputs. Engine code is generic over its storage and cannot call this.
    #[cfg(any(test, feature = "test-support"))]
    pub fn delete_pending_application_events(&self, ids: &[MessageId]) -> StorageResult<()> {
        self.write_message_transaction(|| {
            let conn = self.lock()?;
            ids.iter()
                .try_for_each(|id| crate::cross::projection::acknowledge_outbox(&conn, id))
        })
    }

    /// Monotonic local `cgka_messages` write count paired with SQLite's
    /// `PRAGMA data_version` so callers can detect both same-connection and
    /// cross-connection `cgka_messages` mutations cheaply in read-only paths.
    /// Returns `None` while a transaction is active on this connection so
    /// callers never cache an uncommitted view that could be rolled back.
    pub fn cgka_message_write_token(&self) -> StorageResult<Option<(u64, i64)>> {
        let conn = self.lock()?;
        if !conn.is_autocommit() {
            return Ok(None);
        }
        let data_version: i64 = conn
            .query_row_cached("PRAGMA data_version", [], |row| row.get(0))
            .storage()?;
        Ok(Some((
            self.connection.cgka_message_write_generation(),
            data_version,
        )))
    }

    fn write_message_transaction(
        &self,
        write: impl Fn() -> StorageResult<()>,
    ) -> StorageResult<()> {
        if self.connection.is_current_thread_transaction_owner() {
            write()
        } else {
            retry_on_busy(|| self.connection.with_transaction(&write))
        }
    }
}

impl MessageStorage for SqliteAccountStorage {
    fn put_message(&self, record: &MessageRecord) -> StorageResult<()> {
        let maybe_completed_welcome = record.state == MessageState::Processed
            && matches!(
                StoredMessagePayload::decode(&record.payload),
                Ok(StoredMessagePayload::OutboundWelcome { .. })
            );
        if maybe_completed_welcome {
            let write = || {
                self.connection.with_transaction(|| {
                    let conn = self.lock()?;
                    self.connection.note_cgka_message_write();
                    put_message_on_connection(&conn, None, record)?;
                    super::maintenance::compact_completed_welcome_fanout_on_connection(
                        &conn, &record.id,
                    )
                })
            };
            return self.retry_write(write);
        }
        if record.state == MessageState::PeelDeferred {
            let write = || {
                self.connection.with_transaction(|| {
                    let conn = self.lock()?;
                    self.connection.note_cgka_message_write();
                    let existed: bool = conn
                        .query_row_cached(
                            "SELECT EXISTS(SELECT 1 FROM cgka_messages WHERE id = ?1)",
                            params![record.id.as_slice()],
                            |row| row.get(0),
                        )
                        .storage()?;
                    let returned_order = put_message_returning_order_on_connection(&conn, record)?;
                    // Always advance `cgka_openmls_write_epoch` for PeelDeferred
                    // writes so any sibling connection (even freshly opened)
                    // observes the write via `openmls_data_version()`, while
                    // this connection's TEMP trigger subtracts its own bump so
                    // in-order local appends do not invalidate its own cursor.
                    conn.execute_cached(
                        "UPDATE cgka_openmls_write_epoch SET generation = generation + 1 WHERE singleton = 1",
                        [],
                    )
                    .storage()?;
                    let previous_highest = self
                        .highest_deferred_insert_order
                        .fetch_max(returned_order, std::sync::atomic::Ordering::Relaxed);
                    let backdated_in_group = {
                        let mut by_group = self
                            .highest_deferred_epoch_by_group
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        let entry = by_group.entry(record.group_id.clone());
                        let backdated = match &entry {
                            std::collections::hash_map::Entry::Occupied(occ) => {
                                record.epoch.0 < *occ.get()
                            }
                            std::collections::hash_map::Entry::Vacant(_) => false,
                        };
                        entry
                            .and_modify(|max_epoch| *max_epoch = (*max_epoch).max(record.epoch.0))
                            .or_insert(record.epoch.0);
                        backdated
                    };
                    if existed || returned_order <= previous_highest || backdated_in_group {
                        self.deferred_peel_overwrite_gen
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    Ok(())
                })
            };
            return self.retry_write(write);
        }
        let write = || {
            let conn = self.lock()?;
            self.connection.note_cgka_message_write();
            put_message_on_connection(&conn, None, record)
        };
        // Single autocommit statement: safe to retry as a complete unit on
        // transient lock contention (issue #484).
        self.retry_write(write)
    }

    fn get_message(&self, id: &MessageId) -> StorageResult<MessageRecord> {
        let columns = self
            .lock()?
            .query_row_cached(
                &format!("SELECT {MESSAGE_COLUMNS} FROM cgka_messages WHERE id = ?1"),
                params![id.as_slice()],
                message_columns,
            )
            .optional()
            .storage()?
            .ok_or(StorageError::NotFound)?;
        decode_message_columns(columns)
    }

    fn get_messages(
        &self,
        ids: &[MessageId],
    ) -> StorageResult<std::collections::HashMap<MessageId, MessageRecord>> {
        let mut records = std::collections::HashMap::with_capacity(ids.len());
        if ids.is_empty() {
            return Ok(records);
        }
        let conn = self.lock()?;
        let mut statement = conn
            .prepare_cached(&format!(
                "SELECT {MESSAGE_COLUMNS} FROM cgka_messages WHERE id IN rarray(?1)"
            ))
            .storage()?;
        let rows = statement
            .query_map([super::message_id_array(ids)], message_columns)
            .storage()?;
        for row in rows {
            let record = decode_message_columns(row.storage()?)?;
            records.insert(record.id.clone(), record);
        }
        Ok(records)
    }

    fn delete_message(&self, id: &MessageId) -> StorageResult<()> {
        self.with_immediate_write(|conn| {
            self.connection.note_cgka_message_write();
            delete_message_on_connection(conn, id)
        })
    }

    fn release_message_for_replay(&self, record: &MessageRecord) -> StorageResult<()> {
        let release = || {
            let conn = self.lock()?;
            // App ownership is durable before engine hydration. It must not
            // depend on individual receipts: the app's active seen ring may
            // not have checkpointed yet, and inventory writes are best-effort.
            // A standalone engine has no app consumer and needs only deletion.
            if !crate::cross::release::app_owns_released_messages(&conn)? {
                self.connection.note_cgka_message_write();
                return delete_message_on_connection(&conn, &record.id);
            }
            // Bound journal metadata even if a host never consumes it. At the
            // bound, fail before deleting bytes; never evict replay evidence.
            let recorded = conn
                .execute_cached(
                    "INSERT INTO cgka_released_transport_receipts(id, group_id, epoch)
                 SELECT ?1, ?2, ?3 WHERE
                    (SELECT count(*) FROM cgka_released_transport_receipts) < ?4
                    OR EXISTS(SELECT 1 FROM cgka_released_transport_receipts WHERE id = ?1)
                 ON CONFLICT(id) DO UPDATE SET epoch = excluded.epoch, stall_evidence = 1",
                    params![
                        record.id.as_slice(),
                        record.group_id.as_slice(),
                        epoch_to_i64(record.epoch)?,
                        RELEASED_TRANSPORT_RECEIPT_CAPACITY
                    ],
                )
                .storage()?;
            if recorded == 0 {
                return Err(StorageError::Backend(
                    "released transport receipt journal is full".into(),
                ));
            }
            crate::cross::release::retire_transport_receipts(&conn, &record.id)?;
            self.connection.note_cgka_message_write();
            delete_message_on_connection(&conn, &record.id)
        };
        self.write_message_transaction(release)
    }

    fn update_message_state(&self, id: &MessageId, new_state: MessageState) -> StorageResult<()> {
        self.with_immediate_write(|conn| {
            self.connection.note_cgka_message_write();
            if let Some((order, group_id, epoch)) =
                update_message_state_on_connection(conn, id, new_state)?
            {
                self.highest_deferred_insert_order
                    .fetch_max(order, std::sync::atomic::Ordering::Relaxed);
                let mut by_group = self
                    .highest_deferred_epoch_by_group
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                by_group
                    .entry(group_id)
                    .and_modify(|max_epoch| *max_epoch = (*max_epoch).max(epoch))
                    .or_insert(epoch);
                self.deferred_peel_overwrite_gen
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            Ok(())
        })
    }

    fn list_messages(
        &self,
        group_id: &GroupId,
        at_or_after_epoch: EpochId,
    ) -> StorageResult<Vec<MessageRecord>> {
        let conn = self.lock()?;
        list_messages_on_connection(&conn, group_id, at_or_after_epoch, None)
    }

    fn has_messages_in_states(
        &self,
        group_id: &GroupId,
        states: &[MessageState],
        at_or_after_epoch: EpochId,
    ) -> StorageResult<bool> {
        if states.is_empty() {
            return Ok(false);
        }
        let sql = format!(
            "SELECT EXISTS(
                SELECT 1 FROM cgka_messages
                WHERE group_id = ?1 AND epoch >= ?2 AND state IN ({})
             )",
            state_placeholders(states)
        );
        let conn = self.lock()?;
        conn.query_row_cached(
            &sql,
            rusqlite::params_from_iter(state_query_params(group_id, at_or_after_epoch, states)?),
            |row| row.get(0),
        )
        .storage()
    }

    fn list_deferred_message_metadata(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Vec<DeferredMessageMetadata>> {
        // Full listing preserves documented `insert_order` order (used by
        // history recovery id limits in `engine.rs`), distinct from the
        // epoch-ordered cursor pagination of `list_deferred_message_metadata_page`.
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT id, group_id, epoch, storage_format,
                    CASE WHEN storage_format = 1 THEN record END,
                    CASE WHEN typeof(payload) = 'blob' THEN length(payload) END,
                    deferred_peel
             FROM cgka_messages
             WHERE group_id = ?1 AND state = ?2 AND epoch >= 0
             ORDER BY insert_order",
            )
            .storage()?;
        let rows = stmt
            .query_map(
                params![
                    group_id.as_slice(),
                    message_state_to_i64(MessageState::PeelDeferred),
                ],
                |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, Option<Vec<u8>>>(4)?,
                        row.get::<_, Option<i64>>(5)?,
                        row.get::<_, Option<Vec<u8>>>(6)?,
                    ))
                },
            )
            .storage()?;
        rows.map(|row| {
            let (id, group_id, epoch, format, record, payload_len, lifecycle) = row.storage()?;
            match format {
                1 => {
                    let record = record.ok_or_else(|| {
                        StorageError::Serialization(
                            "legacy message row is missing its record blob".into(),
                        )
                    })?;
                    Ok(DeferredMessageMetadata::from(deserialize::<MessageRecord>(
                        &record,
                    )?))
                }
                NORMALIZED_MESSAGE_STORAGE_FORMAT => Ok(DeferredMessageMetadata {
                    id: MessageId::new(id),
                    group_id: GroupId::new(group_id),
                    epoch: EpochId(i64_to_u64(epoch)?),
                    payload_len: usize::try_from(payload_len.ok_or_else(|| {
                        StorageError::Serialization(
                            "normalized message row is missing its payload blob".into(),
                        )
                    })?)
                    .map_err(|_| {
                        StorageError::Serialization("invalid deferred payload length".into())
                    })?,
                    deferred_peel: lifecycle
                        .as_deref()
                        .map(deserialize::<DeferredPeelLifecycle>)
                        .transpose()?,
                }),
                version => Err(StorageError::Serialization(format!(
                    "unsupported message storage format {version}"
                ))),
            }
        })
        .collect()
    }

    fn count_deferred_messages(&self, group_id: &GroupId) -> StorageResult<usize> {
        let state_i64 = message_state_to_i64(MessageState::PeelDeferred);
        let conn = self.lock()?;
        let count: i64 = conn
            .query_row_cached(
                "SELECT COUNT(*) FROM cgka_messages WHERE group_id = ?1 AND state = ?2",
                params![group_id.as_slice(), state_i64],
                |row| row.get(0),
            )
            .storage()?;
        usize::try_from(count.max(0)).map_err(|e| StorageError::Backend(e.to_string()))
    }

    fn list_deferred_message_metadata_page(
        &self,
        group_id: &GroupId,
        after_cursor: Option<(u64, u64)>,
        limit: usize,
    ) -> StorageResult<Vec<((u64, u64), DeferredMessageMetadata)>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let state_i64 = message_state_to_i64(MessageState::PeelDeferred);
        let conn = self.lock()?;
        let decode_row = |row: &rusqlite::Row<'_>| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, Option<Vec<u8>>>(5)?,
                row.get::<_, Option<i64>>(6)?,
                row.get::<_, Option<Vec<u8>>>(7)?,
            ))
        };
        let mut raw_rows = Vec::new();
        let next_epoch_bound: i64 = match after_cursor {
            Some((after_epoch, after_order)) => {
                let after_epoch_i64 = u64_to_i64(after_epoch)?;
                let after_order_i64 = i64::try_from(after_order).unwrap_or(i64::MAX);
                let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
                // Equality on `epoch` lets SQLite seek directly to
                // `(group_id, state, epoch, rowid > ?)` in
                // `idx_cgka_messages_group_state_epoch` with zero within-epoch
                // prefix scan (mdk#5205).
                let mut same_stmt = conn
                    .prepare_cached(DEFERRED_MESSAGE_METADATA_SAME_EPOCH_SQL)
                    .storage()?;
                for row in same_stmt
                    .query_map(
                        params![
                            group_id.as_slice(),
                            state_i64,
                            after_epoch_i64,
                            after_order_i64,
                            limit_i64,
                        ],
                        decode_row,
                    )
                    .storage()?
                {
                    raw_rows.push(row.storage()?);
                }
                after_epoch_i64
            }
            None => -1,
        };
        if raw_rows.len() < limit {
            let remaining_i64 = i64::try_from(limit - raw_rows.len()).unwrap_or(i64::MAX);
            let mut next_stmt = conn
                .prepare_cached(DEFERRED_MESSAGE_METADATA_NEXT_EPOCH_SQL)
                .storage()?;
            for row in next_stmt
                .query_map(
                    params![
                        group_id.as_slice(),
                        state_i64,
                        next_epoch_bound,
                        remaining_i64
                    ],
                    decode_row,
                )
                .storage()?
            {
                raw_rows.push(row.storage()?);
            }
        }
        let mut max_order = 0u64;
        let mut max_epoch: Option<u64> = None;
        let mut result = Vec::with_capacity(raw_rows.len());
        for (insert_order, id, group_id, epoch, format, record, payload_len, lifecycle) in raw_rows
        {
            let order = i64_to_u64(insert_order)?;
            max_order = max_order.max(order);
            let metadata = match format {
                1 => {
                    let record = record.ok_or_else(|| {
                        StorageError::Serialization(
                            "legacy message row is missing its record blob".into(),
                        )
                    })?;
                    DeferredMessageMetadata::from(deserialize::<MessageRecord>(&record)?)
                }
                NORMALIZED_MESSAGE_STORAGE_FORMAT => DeferredMessageMetadata {
                    id: MessageId::new(id),
                    group_id: GroupId::new(group_id),
                    epoch: EpochId(i64_to_u64(epoch)?),
                    payload_len: usize::try_from(payload_len.ok_or_else(|| {
                        StorageError::Serialization(
                            "normalized message row is missing its payload blob".into(),
                        )
                    })?)
                    .map_err(|_| {
                        StorageError::Serialization("invalid deferred payload length".into())
                    })?,
                    deferred_peel: lifecycle
                        .as_deref()
                        .map(deserialize::<DeferredPeelLifecycle>)
                        .transpose()?,
                },
                version => {
                    return Err(StorageError::Serialization(format!(
                        "unsupported message storage format {version}"
                    )));
                }
            };
            max_epoch = Some(max_epoch.map_or(metadata.epoch.0, |m| m.max(metadata.epoch.0)));
            result.push(((metadata.epoch.0, order), metadata));
        }
        if max_order > 0 {
            self.highest_deferred_insert_order
                .fetch_max(max_order, std::sync::atomic::Ordering::Relaxed);
        }
        if let Some(observed_max_epoch) = max_epoch {
            let mut by_group = self
                .highest_deferred_epoch_by_group
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            by_group
                .entry(group_id.clone())
                .and_modify(|e| *e = (*e).max(observed_max_epoch))
                .or_insert(observed_max_epoch);
        }
        Ok(result)
    }

    fn deferred_peel_metadata_generation(&self) -> StorageResult<Option<(u64, u64)>> {
        // Use `openmls_data_version()` rather than raw `PRAGMA data_version` so
        // app-table projection/read-state commits on `marmot-app`'s sibling
        // connection never invalidate the engine's deferred-peel cursor (mdk#5205).
        let protocol_foreign_version = self.openmls_data_version()?;
        let overwrite_gen = self
            .deferred_peel_overwrite_gen
            .load(std::sync::atomic::Ordering::Relaxed);
        Ok(Some((protocol_foreign_version, overwrite_gen)))
    }

    fn update_deferred_peel_lifecycle(
        &self,
        id: &MessageId,
        group_id: &GroupId,
        expected_epoch: EpochId,
        expected_payload: Option<&[u8]>,
        expected_previous: Option<&DeferredPeelLifecycle>,
        lifecycle: &DeferredPeelLifecycle,
    ) -> StorageResult<bool> {
        let expected_epoch_i64 = epoch_to_i64(expected_epoch)?;
        let expected_encoded = expected_previous.map(serialize).transpose()?;
        let encoded = serialize(lifecycle)?;
        let write = || {
            let conn = self.lock()?;
            let updated = if let Some(payload) = expected_payload {
                conn.execute_cached(
                    "UPDATE cgka_messages
                     SET deferred_peel = ?1
                     WHERE id = ?2
                       AND group_id = ?3
                       AND state = ?4
                       AND storage_format = ?5
                       AND epoch = ?6
                       AND payload = ?7
                       AND deferred_peel IS ?8",
                    params![
                        encoded,
                        id.as_slice(),
                        group_id.as_slice(),
                        message_state_to_i64(MessageState::PeelDeferred),
                        NORMALIZED_MESSAGE_STORAGE_FORMAT,
                        expected_epoch_i64,
                        payload,
                        expected_encoded,
                    ],
                )
                .storage()?
            } else {
                conn.execute_cached(
                    "UPDATE cgka_messages
                     SET deferred_peel = ?1
                     WHERE id = ?2
                       AND group_id = ?3
                       AND state = ?4
                       AND storage_format = ?5
                       AND epoch = ?6
                       AND deferred_peel IS ?7",
                    params![
                        encoded,
                        id.as_slice(),
                        group_id.as_slice(),
                        message_state_to_i64(MessageState::PeelDeferred),
                        NORMALIZED_MESSAGE_STORAGE_FORMAT,
                        expected_epoch_i64,
                        expected_encoded,
                    ],
                )
                .storage()?
            };
            if updated > 0 {
                self.connection.note_cgka_message_write();
                return Ok(true);
            }
            drop(conn);
            // Slow fallback inside an immediate transaction (atomic across
            // sibling connections): handles (a) historical format-2 rows whose
            // stored JSON bytes omit newly added defaulted fields (e.g.
            // pre-#1957 `live_context_attempts`), and (b) legacy format-1 row
            // promotion. Both verify decoded `expected_previous`, `epoch`, and
            // optional `payload` atomically.
            self.connection.with_transaction(|| {
                type StoredDeferredCasRow = (i64, i64, Option<Vec<u8>>, Option<Vec<u8>>);
                let conn = self.lock()?;
                let existing: Option<StoredDeferredCasRow> = conn
                    .query_row_cached(
                        "SELECT storage_format, epoch, payload, deferred_peel FROM cgka_messages
                         WHERE id = ?1 AND group_id = ?2 AND state = ?3",
                        params![
                            id.as_slice(),
                            group_id.as_slice(),
                            message_state_to_i64(MessageState::PeelDeferred),
                        ],
                        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                    )
                    .optional()
                    .storage()?;
                let Some((storage_format, stored_epoch, stored_payload, stored_bytes)) = existing
                else {
                    return Ok(false);
                };
                if storage_format == NORMALIZED_MESSAGE_STORAGE_FORMAT {
                    if stored_epoch != expected_epoch_i64
                        || expected_payload.is_some_and(|p| stored_payload.as_deref() != Some(p))
                    {
                        return Ok(false);
                    }
                    let stored_lifecycle: Option<DeferredPeelLifecycle> = stored_bytes
                        .as_deref()
                        .map(deserialize)
                        .transpose()?;
                    if stored_lifecycle.as_ref() != expected_previous {
                        return Ok(false);
                    }
                    self.connection.note_cgka_message_write();
                    let changed = conn
                        .execute_cached(
                            "UPDATE cgka_messages
                             SET deferred_peel = ?1
                             WHERE id = ?2
                               AND group_id = ?3
                               AND state = ?4
                               AND storage_format = ?5
                               AND epoch = ?6
                               AND deferred_peel IS ?7",
                            params![
                                encoded,
                                id.as_slice(),
                                group_id.as_slice(),
                                message_state_to_i64(MessageState::PeelDeferred),
                                NORMALIZED_MESSAGE_STORAGE_FORMAT,
                                expected_epoch_i64,
                                stored_bytes,
                            ],
                        )
                        .storage()?;
                    return Ok(changed > 0);
                }
                if storage_format == 1 {
                    let columns = conn
                        .query_row_cached(
                            &format!(
                                "SELECT {MESSAGE_COLUMNS} FROM cgka_messages
                                 WHERE id = ?1 AND group_id = ?2 AND state = ?3 AND storage_format = 1"
                            ),
                            params![
                                id.as_slice(),
                                group_id.as_slice(),
                                message_state_to_i64(MessageState::PeelDeferred),
                            ],
                            message_columns,
                        )
                        .optional()
                        .storage()?;
                    if let Some(columns) = columns {
                        let mut record = decode_message_columns(columns)?;
                        if record.epoch == expected_epoch
                            && expected_payload.is_none_or(|p| record.payload.as_slice() == p)
                            && record.deferred_peel.as_ref() == expected_previous
                        {
                            record.deferred_peel = Some(lifecycle.clone());
                            self.connection.note_cgka_message_write();
                            put_message_on_connection(&conn, None, &record)?;
                            return Ok(true);
                        }
                    }
                }
                Ok(false)
            })
        };
        self.retry_write(write)
    }

    fn delete_deferred_peel_message_if_matches(
        &self,
        id: &MessageId,
        group_id: &GroupId,
        expected_epoch: EpochId,
        expected_payload: &[u8],
        expected_previous: Option<&DeferredPeelLifecycle>,
    ) -> StorageResult<bool> {
        let expected_epoch_i64 = epoch_to_i64(expected_epoch)?;
        let expected_encoded = expected_previous.map(serialize).transpose()?;
        let write = || {
            self.connection.with_transaction(|| {
                type StoredDeferredCasRow = (i64, i64, Option<Vec<u8>>, Option<Vec<u8>>);
                let conn = self.lock()?;
                let deleted = conn
                    .execute_cached(
                        "DELETE FROM cgka_messages
                         WHERE id = ?1
                           AND group_id = ?2
                           AND state = ?3
                           AND storage_format = ?4
                           AND epoch = ?5
                           AND payload = ?6
                           AND deferred_peel IS ?7",
                        params![
                            id.as_slice(),
                            group_id.as_slice(),
                            message_state_to_i64(MessageState::PeelDeferred),
                            NORMALIZED_MESSAGE_STORAGE_FORMAT,
                            expected_epoch_i64,
                            expected_payload,
                            expected_encoded,
                        ],
                    )
                    .storage()?;
                if deleted > 0 {
                    self.connection.note_cgka_message_write();
                    return Ok(true);
                }
                let existing: Option<StoredDeferredCasRow> = conn
                    .query_row_cached(
                        "SELECT storage_format, epoch, payload, deferred_peel FROM cgka_messages
                         WHERE id = ?1 AND group_id = ?2 AND state = ?3",
                        params![
                            id.as_slice(),
                            group_id.as_slice(),
                            message_state_to_i64(MessageState::PeelDeferred),
                        ],
                        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                    )
                    .optional()
                    .storage()?;
                let Some((storage_format, stored_epoch, stored_payload, stored_bytes)) = existing
                else {
                    return Ok(false);
                };
                if storage_format == NORMALIZED_MESSAGE_STORAGE_FORMAT {
                    if stored_epoch != expected_epoch_i64
                        || stored_payload.as_deref() != Some(expected_payload)
                    {
                        return Ok(false);
                    }
                    let stored_lifecycle: Option<DeferredPeelLifecycle> = stored_bytes
                        .as_deref()
                        .map(deserialize)
                        .transpose()?;
                    if stored_lifecycle.as_ref() != expected_previous {
                        return Ok(false);
                    }
                    self.connection.note_cgka_message_write();
                    let removed = conn
                        .execute_cached(
                            "DELETE FROM cgka_messages WHERE id = ?1 AND group_id = ?2",
                            params![id.as_slice(), group_id.as_slice()],
                        )
                        .storage()?;
                    return Ok(removed > 0);
                }
                if storage_format == 1 {
                    let columns = conn
                        .query_row_cached(
                            &format!(
                                "SELECT {MESSAGE_COLUMNS} FROM cgka_messages
                                 WHERE id = ?1 AND group_id = ?2 AND state = ?3 AND storage_format = 1"
                            ),
                            params![
                                id.as_slice(),
                                group_id.as_slice(),
                                message_state_to_i64(MessageState::PeelDeferred),
                            ],
                            message_columns,
                        )
                        .optional()
                        .storage()?;
                    if let Some(columns) = columns {
                        let record = decode_message_columns(columns)?;
                        if record.epoch == expected_epoch
                            && record.payload.as_slice() == expected_payload
                            && record.deferred_peel.as_ref() == expected_previous
                        {
                            self.connection.note_cgka_message_write();
                            let removed = conn
                                .execute_cached(
                                    "DELETE FROM cgka_messages WHERE id = ?1 AND group_id = ?2",
                                    params![id.as_slice(), group_id.as_slice()],
                                )
                                .storage()?;
                            return Ok(removed > 0);
                        }
                    }
                }
                Ok(false)
            })
        };
        self.retry_write(write)
    }

    fn list_messages_in_states(
        &self,
        group_id: &GroupId,
        states: &[MessageState],
        at_or_after_epoch: EpochId,
    ) -> StorageResult<Vec<MessageRecord>> {
        if states.is_empty() {
            return Ok(Vec::new());
        }
        let sql = state_filtered_message_sql(states);
        let conn = self.lock()?;
        let mut stmt = conn.prepare_cached(&sql).storage()?;
        let records = stmt
            .query_map(
                rusqlite::params_from_iter(state_query_params(
                    group_id,
                    at_or_after_epoch,
                    states,
                )?),
                message_columns,
            )
            .storage()?
            .collect::<Result<Vec<_>, _>>()
            .storage()?;
        records.into_iter().map(decode_message_columns).collect()
    }

    fn list_openmls_messages_in_states(
        &self,
        group_id: &GroupId,
        states: &[MessageState],
        at_or_after_epoch: EpochId,
        filter: OpenMlsContentFilter,
    ) -> StorageResult<Vec<MessageRecord>> {
        let Some((sql, filter_epochs)) = openmls_filtered_message_sql(states, filter) else {
            return Ok(Vec::new());
        };
        let mut bound = vec![
            rusqlite::types::Value::Blob(group_id.as_slice().to_vec()),
            rusqlite::types::Value::Integer(epoch_to_i64(at_or_after_epoch)?),
        ];
        bound.extend(
            filter_epochs
                .into_iter()
                .map(rusqlite::types::Value::Integer),
        );
        let conn = self.lock()?;
        let mut stmt = conn.prepare_cached(&sql).storage()?;
        let records = stmt
            .query_map(rusqlite::params_from_iter(bound), message_columns)
            .storage()?
            .collect::<Result<Vec<_>, _>>()
            .storage()?;
        records.into_iter().map(decode_message_columns).collect()
    }

    fn load_group_hydration_messages(
        &self,
        group_id: &GroupId,
        scan_floor: EpochId,
        ceiling: EpochId,
    ) -> StorageResult<HydrationMessages> {
        // Hold one read snapshot across the combined indexed record query and
        // the `PeelDeferred` existence probe so a concurrent writer moving a
        // row between state sets (e.g. `Created` -> `Processed` or
        // `PeelDeferred` -> `Created`) cannot hide or duplicate it, and return
        // all matched rows in global `insert_order` arrival sequence.
        //
        // Not `with_read_snapshot`: its `query_only` write guard expires every
        // compiled statement on the connection, and startup runs this once per
        // group (mdk#4849). Both queries here are fixed reads.
        self.connection.with_transaction_mode(true, || {
            let (sql, filter_epochs) = hydration_messages_sql(scan_floor, ceiling);
            let mut bound = vec![
                rusqlite::types::Value::Blob(group_id.as_slice().to_vec()),
                rusqlite::types::Value::Integer(epoch_to_i64(scan_floor)?),
            ];
            bound.extend(
                filter_epochs
                    .into_iter()
                    .map(rusqlite::types::Value::Integer),
            );
            let records = {
                let conn = self.lock()?;
                let mut stmt = conn.prepare_cached(&sql).storage()?;
                let rows = stmt
                    .query_map(rusqlite::params_from_iter(bound), message_columns)
                    .storage()?
                    .collect::<Result<Vec<_>, _>>()
                    .storage()?;
                rows.into_iter()
                    .map(decode_message_columns)
                    .collect::<StorageResult<Vec<_>>>()?
            };
            let has_deferred_peels =
                self.has_messages_in_states(group_id, &[MessageState::PeelDeferred], EpochId(0))?;
            Ok(HydrationMessages {
                records,
                has_deferred_peels,
            })
        })
    }

    fn visit_messages_in_states(
        &self,
        group_id: &GroupId,
        states: &[MessageState],
        at_or_after_epoch: EpochId,
        visitor: &mut dyn FnMut(MessageRecord) -> bool,
    ) -> StorageResult<()> {
        if states.is_empty() {
            return Ok(());
        }
        let sql = state_filtered_message_sql(states);
        let conn = self.lock()?;
        let mut stmt = conn.prepare_cached(&sql).storage()?;
        let rows = stmt
            .query_map(
                rusqlite::params_from_iter(state_query_params(
                    group_id,
                    at_or_after_epoch,
                    states,
                )?),
                message_columns,
            )
            .storage()?;
        for row in rows {
            if !visitor(decode_message_columns(row.storage()?)?) {
                break;
            }
        }
        Ok(())
    }

    fn put_pending_application_event(&self, event: &GroupEvent) -> StorageResult<()> {
        let (group_id, message_id) = match event {
            GroupEvent::MessageReceived {
                group_id,
                message_id,
                ..
            } => (group_id, message_id),
            GroupEvent::GroupJoined {
                group_id,
                via_welcome,
                ..
            } => (group_id, via_welcome),
            _ => {
                return Err(StorageError::Backend(
                    "pending application outbox accepts only MessageReceived and GroupJoined events"
                        .to_owned(),
                ));
            }
        };
        let record = serialize(event)?;
        let write = || {
            let conn = self.lock()?;
            if let GroupEvent::MessageReceived {
                group_id,
                message_id,
                epoch,
                sender,
                payload,
                authority,
                retention,
                ..
            } = event
            {
                if authority.is_none()
                    && cgka_traits::MarmotAppEvent::decode(payload).is_ok_and(|event| {
                        cgka_traits::reporting::requires_source_authority(event.kind)
                    })
                {
                    let request = cgka_traits::app_event::PendingAppMessageAuthority {
                        group_id: group_id.clone(),
                        message_id: message_id.clone(),
                        epoch: *epoch,
                        sender: sender.clone(),
                        payload_digest: Sha256::digest(payload).into(),
                        retention: *retention,
                    };
                    conn.execute_cached(
                        "INSERT OR IGNORE INTO pending_application_authority VALUES(?1,?2,?3)",
                        params![
                            message_id.as_slice(),
                            group_id.as_slice(),
                            serialize(&request)?
                        ],
                    )
                    .storage()?;
                } else {
                    conn.execute_cached(
                        "DELETE FROM pending_application_authority WHERE message_id=?1",
                        params![message_id.as_slice()],
                    )
                    .storage()?;
                }
            }
            let inserted = conn
                .execute_cached(
                    "INSERT INTO pending_application_events (
                        message_id, group_id, message_insert_order, record
                     )
                     SELECT ?1, ?2, insert_order, ?3
                     FROM cgka_messages
                     WHERE id = ?1 AND group_id = ?2
                     ON CONFLICT(message_id) DO NOTHING",
                    params![message_id.as_slice(), group_id.as_slice(), &record],
                )
                .storage()?;
            if inserted == 0 {
                let existing = conn
                    .query_row_cached(
                        "SELECT record FROM pending_application_events WHERE message_id = ?1",
                        params![message_id.as_slice()],
                        |row| row.get::<_, Vec<u8>>(0),
                    )
                    .optional()
                    .storage()?;
                return match existing {
                    Some(existing) if existing == record => Ok(()),
                    Some(existing) if pending_authority_upgrade(&existing, event)? => {
                        conn.execute_cached(
                            "UPDATE pending_application_events SET record=?2 WHERE message_id=?1",
                            params![message_id.as_slice(), record],
                        )
                        .storage()?;
                        Ok(())
                    }
                    Some(_) => Err(StorageError::Backend(
                        "pending application event id reused with different content".to_owned(),
                    )),
                    None => Err(StorageError::NotFound),
                };
            }
            Ok(())
        };
        self.write_message_transaction(write)
    }

    fn list_pending_application_events(&self) -> StorageResult<Vec<GroupEvent>> {
        self.list_records(
            "SELECT record
                 FROM pending_application_events
                 ORDER BY message_insert_order, message_id",
            [],
            deserialize,
        )
    }

    fn pending_application_authority_batch(
        &self,
        after: Option<&MessageId>,
        limit: usize,
    ) -> StorageResult<Vec<cgka_traits::app_event::PendingAppMessageAuthority>> {
        let conn = self.lock()?;
        let limit = limit.min(100) as i64;
        // Split the optional cursor so SQLite seeks `message_id > ?1` on the
        // primary key instead of scanning from the first row on every page.
        let rows = match after {
            Some(after) => {
                let mut stmt = conn
                    .prepare_cached(
                        "SELECT record FROM pending_application_authority
                         WHERE message_id > ?1 ORDER BY message_id LIMIT ?2",
                    )
                    .storage()?;
                stmt.query_map(params![after.as_slice(), limit], |r| r.get::<_, Vec<u8>>(0))
                    .storage()?
                    .collect::<Result<Vec<_>, _>>()
                    .storage()?
            }
            None => {
                let mut stmt = conn
                    .prepare_cached(
                        "SELECT record FROM pending_application_authority
                         ORDER BY message_id LIMIT ?1",
                    )
                    .storage()?;
                stmt.query_map(params![limit], |r| r.get::<_, Vec<u8>>(0))
                    .storage()?
                    .collect::<Result<Vec<_>, _>>()
                    .storage()?
            }
        };
        rows.iter().map(|r| deserialize(r)).collect()
    }

    fn create_group_state_checkpoint(
        &self,
        group_id: &GroupId,
        checkpoint: &GroupStateCheckpointRef,
    ) -> StorageResult<()> {
        snapshots::create_group_state_checkpoint(self, group_id, checkpoint)
    }

    fn restore_group_state_checkpoint(
        &self,
        group_id: &GroupId,
        checkpoint_id: &str,
    ) -> StorageResult<()> {
        snapshots::restore_group_state_checkpoint(self, group_id, checkpoint_id)
    }

    fn list_group_state_checkpoints(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Vec<GroupStateCheckpointRef>> {
        snapshots::list_group_state_checkpoints(self, group_id)
    }

    fn release_group_state_checkpoint(
        &self,
        group_id: &GroupId,
        checkpoint_id: &str,
    ) -> StorageResult<()> {
        snapshots::release_group_state_checkpoint(self, group_id, checkpoint_id)
    }

    fn put_ingress_dedup_marker(&self, id: &MessageId) -> StorageResult<()> {
        retry_on_busy(|| {
            self.connection.with_transaction(|| {
                let conn = self.lock()?;
                conn.execute_cached(
                    "INSERT OR IGNORE INTO cgka_ingress_dedup (id) VALUES (?1)",
                    params![id.as_slice()],
                )
                .storage()?;
                conn.execute_cached(
                    "DELETE FROM cgka_ingress_dedup
                     WHERE insert_order <= (
                        SELECT insert_order FROM cgka_ingress_dedup
                        ORDER BY insert_order DESC LIMIT 1 OFFSET ?1
                     )",
                    params![INGRESS_DEDUP_MARKER_CAPACITY],
                )
                .storage()?;
                Ok(())
            })
        })
    }

    fn has_ingress_dedup_marker(&self, id: &MessageId) -> StorageResult<bool> {
        self.lock()?
            .query_row_cached(
                "SELECT EXISTS(SELECT 1 FROM cgka_ingress_dedup WHERE id = ?1)",
                params![id.as_slice()],
                |row| row.get(0),
            )
            .storage()
    }

    fn put_processed_transport_id(
        &self,
        group_id: &GroupId,
        transport_id: &MessageId,
    ) -> StorageResult<()> {
        let write = || {
            let conn = self.lock()?;
            put_processed_transport_id_on_connection(&conn, group_id, transport_id)
        };
        self.retry_write(write)
    }

    fn has_processed_transport_id(&self, transport_id: &MessageId) -> StorageResult<bool> {
        self.lock()?
            .query_row_cached(
                "SELECT EXISTS(
                    SELECT 1 FROM cgka_processed_transport_ids WHERE id = ?1
                 )",
                params![transport_id.as_slice()],
                |row| row.get(0),
            )
            .storage()
    }

    fn create_group_snapshot(&self, group_id: &GroupId, name: &str) -> StorageResult<()> {
        snapshots::create(self, group_id, name)
    }

    fn create_group_state_snapshot(&self, group_id: &GroupId, name: &str) -> StorageResult<()> {
        snapshots::create_state_scoped(self, group_id, name)
    }

    fn group_snapshot_fingerprint(
        &self,
        group_id: &GroupId,
        name: &str,
    ) -> StorageResult<Option<[u8; 32]>> {
        let conn = self.lock()?;
        conn.query_row_cached(
            "SELECT snapshot FROM cgka_group_snapshots WHERE group_id = ?1 AND name = ?2",
            params![group_id.as_slice(), name],
            |row| Ok(Sha256::digest(row.get_ref(0)?.as_blob()?).into()),
        )
        .optional()
        .storage()
    }

    fn list_group_snapshots(&self, group_id: &GroupId) -> StorageResult<Vec<String>> {
        snapshots::list(self, group_id)
    }

    fn rollback_group_to_snapshot(&self, group_id: &GroupId, name: &str) -> StorageResult<()> {
        snapshots::rollback(self, group_id, name)
    }

    fn rollback_group_state_to_snapshot(
        &self,
        group_id: &GroupId,
        name: &str,
    ) -> StorageResult<()> {
        snapshots::rollback_group_state(self, group_id, name)
    }

    fn release_group_snapshot(&self, group_id: &GroupId, name: &str) -> StorageResult<()> {
        #[cfg(any(test, feature = "test-support"))]
        self.connection.snapshot_release_fault(group_id, name)?;
        snapshots::release(self, group_id, name)
    }
}

#[cfg(test)]
thread_local! {
    static FULL_MESSAGE_READS: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
}

fn message_columns(row: &rusqlite::Row<'_>) -> rusqlite::Result<MessageColumns> {
    let columns: MessageColumns = (
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
    );
    #[cfg(test)]
    FULL_MESSAGE_READS.with(|stats| {
        let (rows, bytes) = stats.get();
        stats.set((
            rows + 1,
            bytes + columns.5.as_ref().map_or(0, Vec::len) + columns.6.as_ref().map_or(0, Vec::len),
        ));
    });
    Ok(columns)
}

fn decode_message_columns(columns: MessageColumns) -> StorageResult<MessageRecord> {
    let (id, group_id, epoch, state, storage_format, record, payload, deferred_peel) = columns;
    match storage_format {
        1 => deserialize(record.as_deref().ok_or_else(|| {
            StorageError::Serialization("legacy message row is missing its record blob".to_owned())
        })?),
        NORMALIZED_MESSAGE_STORAGE_FORMAT => Ok(MessageRecord {
            id: MessageId::new(id),
            group_id: GroupId::new(group_id),
            epoch: EpochId(i64_to_u64(epoch)?),
            state: message_state_from_i64(state)?,
            payload: payload.ok_or_else(|| {
                StorageError::Serialization(
                    "normalized message row is missing its payload blob".to_owned(),
                )
            })?,
            deferred_peel: deferred_peel
                .as_deref()
                .map(deserialize::<DeferredPeelLifecycle>)
                .transpose()?,
        }),
        version => Err(StorageError::Serialization(format!(
            "unsupported message storage format {version}"
        ))),
    }
}

fn list_messages_on_connection(
    conn: &rusqlite::Connection,
    group_id: &GroupId,
    at_or_after_epoch: EpochId,
    include_insert_order: Option<&mut Vec<i64>>,
) -> StorageResult<Vec<MessageRecord>> {
    let mut statement = conn
        .prepare_cached(&format!(
            "SELECT insert_order, {MESSAGE_COLUMNS} FROM cgka_messages
             WHERE group_id = ?1 AND epoch >= ?2
             ORDER BY insert_order"
        ))
        .storage()?;
    let rows = statement
        .query_map(
            params![group_id.as_slice(), epoch_to_i64(at_or_after_epoch)?],
            |row| Ok((row.get::<_, i64>(0)?, message_columns_at(row, 1)?)),
        )
        .storage()?
        .collect::<Result<Vec<_>, _>>()
        .storage()?;
    let mut orders = include_insert_order;
    rows.into_iter()
        .map(|(insert_order, columns)| {
            if let Some(orders) = orders.as_deref_mut() {
                orders.push(insert_order);
            }
            decode_message_columns(columns)
        })
        .collect()
}

fn message_columns_at(row: &rusqlite::Row<'_>, offset: usize) -> rusqlite::Result<MessageColumns> {
    Ok((
        row.get(offset)?,
        row.get(offset + 1)?,
        row.get(offset + 2)?,
        row.get(offset + 3)?,
        row.get(offset + 4)?,
        row.get(offset + 5)?,
        row.get(offset + 6)?,
        row.get(offset + 7)?,
    ))
}

pub(super) fn ordered_messages_on_connection(
    conn: &rusqlite::Connection,
    group_id: &GroupId,
) -> StorageResult<Vec<(i64, MessageRecord)>> {
    let mut orders = Vec::new();
    let records = list_messages_on_connection(conn, group_id, EpochId(0), Some(&mut orders))?;
    Ok(orders.into_iter().zip(records).collect())
}

pub(super) fn put_message_returning_order_on_connection(
    conn: &rusqlite::Connection,
    record: &MessageRecord,
) -> StorageResult<u64> {
    put_message_inner_on_connection(conn, None, record, true)?
        .ok_or_else(|| StorageError::Backend("message upsert did not return insert_order".into()))
}

pub(super) fn put_message_on_connection(
    conn: &rusqlite::Connection,
    insert_order: Option<i64>,
    record: &MessageRecord,
) -> StorageResult<()> {
    let _ = put_message_inner_on_connection(conn, insert_order, record, false)?;
    Ok(())
}

fn put_message_inner_on_connection(
    conn: &rusqlite::Connection,
    insert_order: Option<i64>,
    record: &MessageRecord,
    return_order: bool,
) -> StorageResult<Option<u64>> {
    let deferred_peel = record.deferred_peel.as_ref().map(serialize).transpose()?;
    let (openmls_content, openmls_epoch) = openmls_content_columns(&record.payload);
    match insert_order {
        None if return_order => {
            let order: i64 = conn
                .query_row_cached(
                    "INSERT INTO cgka_messages (
                         id, group_id, epoch, state, storage_format, record, payload, deferred_peel,
                         openmls_content, openmls_epoch
                     ) VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6, ?7, ?8, ?9)
                     ON CONFLICT(id) DO UPDATE SET
                        group_id = excluded.group_id,
                        epoch = excluded.epoch,
                        state = excluded.state,
                        storage_format = excluded.storage_format,
                        record = NULL,
                        payload = excluded.payload,
                        deferred_peel = excluded.deferred_peel,
                        openmls_content = excluded.openmls_content,
                        openmls_epoch = excluded.openmls_epoch
                     RETURNING insert_order",
                    params![
                        record.id.as_slice(),
                        record.group_id.as_slice(),
                        epoch_to_i64(record.epoch)?,
                        message_state_to_i64(record.state),
                        NORMALIZED_MESSAGE_STORAGE_FORMAT,
                        &record.payload,
                        deferred_peel,
                        openmls_content,
                        openmls_epoch,
                    ],
                    |row| row.get(0),
                )
                .storage()?;
            Ok(Some(i64_to_u64(order)?))
        }
        None => {
            conn.execute_cached(
                "INSERT INTO cgka_messages (
                     id, group_id, epoch, state, storage_format, record, payload, deferred_peel,
                     openmls_content, openmls_epoch
                 ) VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6, ?7, ?8, ?9)
                 ON CONFLICT(id) DO UPDATE SET
                    group_id = excluded.group_id,
                    epoch = excluded.epoch,
                    state = excluded.state,
                    storage_format = excluded.storage_format,
                    record = NULL,
                    payload = excluded.payload,
                    deferred_peel = excluded.deferred_peel,
                    openmls_content = excluded.openmls_content,
                    openmls_epoch = excluded.openmls_epoch",
                params![
                    record.id.as_slice(),
                    record.group_id.as_slice(),
                    epoch_to_i64(record.epoch)?,
                    message_state_to_i64(record.state),
                    NORMALIZED_MESSAGE_STORAGE_FORMAT,
                    &record.payload,
                    deferred_peel,
                    openmls_content,
                    openmls_epoch,
                ],
            )
            .storage()?;
            Ok(None)
        }
        Some(insert_order) => {
            conn.execute_cached(
                "INSERT INTO cgka_messages (
                     insert_order, id, group_id, epoch, state, storage_format,
                     record, payload, deferred_peel, openmls_content, openmls_epoch
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, ?7, ?8, ?9, ?10)",
                params![
                    insert_order,
                    record.id.as_slice(),
                    record.group_id.as_slice(),
                    epoch_to_i64(record.epoch)?,
                    message_state_to_i64(record.state),
                    NORMALIZED_MESSAGE_STORAGE_FORMAT,
                    &record.payload,
                    deferred_peel,
                    openmls_content,
                    openmls_epoch,
                ],
            )
            .storage()?;
            Ok(None)
        }
    }
}

/// `(openmls_content, openmls_epoch)` for a stored payload: the content type
/// and epoch of the OpenMLS message it carries, parsed the way the engine's
/// `project_mls_message` parses it.
///
/// Listings only ever *leave out* rows by these columns, so the derivation
/// has to be exact for the rows it classifies and may give up on anything
/// else: whatever it cannot classify is `OPENMLS_CONTENT_UNCLASSIFIED`, which
/// every listing returns for the engine to judge.
pub(super) fn openmls_content_columns(payload: &[u8]) -> (i64, Option<i64>) {
    let Ok(payload) = StoredMessagePayload::decode(payload) else {
        return (OPENMLS_CONTENT_UNCLASSIFIED, None);
    };
    let Some(message) = payload.as_openmls_wire() else {
        return (OPENMLS_CONTENT_NONE, None);
    };
    let Ok(mls) = MlsMessageIn::tls_deserialize_exact(&message.payload) else {
        return (OPENMLS_CONTENT_UNCLASSIFIED, None);
    };
    let protocol: ProtocolMessage = match mls.extract() {
        MlsMessageBodyIn::PrivateMessage(private) => private.into(),
        MlsMessageBodyIn::PublicMessage(public) => public.into(),
        MlsMessageBodyIn::Welcome(_)
        | MlsMessageBodyIn::GroupInfo(_)
        | MlsMessageBodyIn::KeyPackage(_) => return (OPENMLS_CONTENT_UNCLASSIFIED, None),
    };
    // An epoch SQLite cannot hold as INTEGER cannot be compared in SQL.
    let Ok(epoch) = i64::try_from(protocol.epoch().as_u64()) else {
        return (OPENMLS_CONTENT_UNCLASSIFIED, None);
    };
    let content = match protocol.content_type() {
        ContentType::Commit => OPENMLS_CONTENT_COMMIT,
        ContentType::Proposal => OPENMLS_CONTENT_PROPOSAL,
        ContentType::Application => OPENMLS_CONTENT_APPLICATION,
    };
    (content, Some(epoch))
}

/// Rows of a group in `states` at or after an epoch (`?1`, `?2`, then one
/// placeholder per state), in insertion order.
///
/// The row ids come from the covering `(group_id, state, epoch)` index and the
/// rows are then read by id in id order. Asking for the order directly lets
/// the planner walk every row of the group by `(group_id, insert_order)` to
/// skip a sort, so a listing of a rare state paid for the group's whole
/// delivered history. Rows are still read one at a time, so a visitor that
/// stops early leaves the remaining payloads unread.
fn state_filtered_message_sql(states: &[MessageState]) -> String {
    format!(
        "SELECT {MESSAGE_COLUMNS} FROM cgka_messages
         WHERE insert_order IN (
             SELECT insert_order FROM cgka_messages
             WHERE group_id = ?1 AND state IN ({}) AND epoch >= ?2
         )
         ORDER BY insert_order",
        state_placeholders(states)
    )
}

/// SQL for [`MessageStorage::list_openmls_messages_in_states`], binding the
/// group id (`?1`), the epoch floor (`?2`) and the filter's MLS epochs, if
/// any, from `?3` on, returned beside it. `None` when no row can match.
///
/// Each arm selects row ids from the covering
/// `(group_id, state, openmls_content, openmls_epoch)` index, so rows the
/// filter leaves out are never read. Rows whose content is pending (written
/// before migration 0111) or unclassified match every arm that can return
/// them, because only the engine can judge them.
fn openmls_filtered_message_sql(
    states: &[MessageState],
    filter: OpenMlsContentFilter,
) -> Option<(String, Vec<i64>)> {
    let state_list = |states: &[&MessageState]| {
        states
            .iter()
            .map(|state| message_state_to_i64(**state).to_string())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let id_query = |states: &str, contents: &str| {
        format!(
            "SELECT insert_order FROM cgka_messages
             WHERE group_id = ?1 AND state IN ({states}) AND openmls_content IN ({contents})"
        )
    };
    let unknown = format!("{OPENMLS_CONTENT_PENDING}, {OPENMLS_CONTENT_UNCLASSIFIED}");
    let mut arms = Vec::new();
    let mut filter_epochs = Vec::new();
    match filter {
        OpenMlsContentFilter::ApplicationsAt(epoch) => {
            let all: Vec<_> = states.iter().collect();
            if all.is_empty() {
                return None;
            }
            let all = state_list(&all);
            arms.push(id_query(&all, &unknown));
            // No classified application holds an epoch SQLite cannot store.
            if let Ok(epoch) = i64::try_from(epoch.0) {
                filter_epochs.push(epoch);
                arms.push(format!(
                    "{} AND openmls_epoch = ?3",
                    id_query(&all, &OPENMLS_CONTENT_APPLICATION.to_string())
                ));
            }
        }
        OpenMlsContentFilter::CommitsAndProposalsBetween { from, through } => {
            let all: Vec<_> = states.iter().collect();
            if all.is_empty() {
                return None;
            }
            let all = state_list(&all);
            arms.push(id_query(&all, &unknown));
            // No classified commit or proposal holds an epoch SQLite cannot
            // store, so a range starting beyond it holds none.
            if let Ok(from) = i64::try_from(from.0) {
                filter_epochs.extend([from, i64::try_from(through.0).unwrap_or(i64::MAX)]);
                arms.push(format!(
                    "{} AND openmls_epoch BETWEEN ?3 AND ?4",
                    id_query(
                        &all,
                        &format!("{OPENMLS_CONTENT_COMMIT}, {OPENMLS_CONTENT_PROPOSAL}")
                    )
                ));
            }
        }
        OpenMlsContentFilter::NoOpenMlsMessage => {
            let all: Vec<_> = states.iter().collect();
            if !all.is_empty() {
                arms.push(id_query(
                    &state_list(&all),
                    &format!("{OPENMLS_CONTENT_NONE}, {unknown}"),
                ));
            }
        }
        OpenMlsContentFilter::Commits => {
            let all: Vec<_> = states.iter().collect();
            if !all.is_empty() {
                arms.push(id_query(
                    &state_list(&all),
                    &format!("{OPENMLS_CONTENT_COMMIT}, {unknown}"),
                ));
            }
        }
        OpenMlsContentFilter::WithoutProcessedApplicationsThrough(_)
        | OpenMlsContentFilter::WithoutProcessedApplications => {
            let other: Vec<_> = states
                .iter()
                .filter(|state| **state != MessageState::Processed)
                .collect();
            if !other.is_empty() {
                arms.push(id_query(
                    &state_list(&other),
                    &format!(
                        "{OPENMLS_CONTENT_COMMIT}, {OPENMLS_CONTENT_PROPOSAL}, \
                         {OPENMLS_CONTENT_APPLICATION}, {unknown}"
                    ),
                ));
            }
            if states.contains(&MessageState::Processed) {
                let processed = state_list(&[&MessageState::Processed]);
                arms.push(id_query(
                    &processed,
                    &format!("{OPENMLS_CONTENT_COMMIT}, {OPENMLS_CONTENT_PROPOSAL}, {unknown}"),
                ));
                if let OpenMlsContentFilter::WithoutProcessedApplicationsThrough(epoch) = filter {
                    // An epoch beyond SQLite's INTEGER range leaves out every
                    // classified application, all of which hold smaller epochs.
                    filter_epochs.push(i64::try_from(epoch.0).unwrap_or(i64::MAX));
                    arms.push(format!(
                        "{} AND openmls_epoch > ?3",
                        id_query(&processed, &OPENMLS_CONTENT_APPLICATION.to_string())
                    ));
                }
            }
        }
    }
    if arms.is_empty() {
        return None;
    }
    Some((
        format!(
            "SELECT {MESSAGE_COLUMNS} FROM cgka_messages
             WHERE insert_order IN ({}) AND epoch >= ?2
             ORDER BY insert_order",
            arms.join(" UNION ALL ")
        ),
        filter_epochs,
    ))
}

/// Combined indexed row-id selection for
/// [`MessageStorage::load_group_hydration_messages`] returning every matched
/// row in global `insert_order` arrival order:
/// - `Sent`/`Processed` rows at `epoch >= ?2` that are commits/proposals in
///   `[scan_floor, ceiling]` (or unclassified/pending legacy rows), and
/// - pending `Created`/`Retryable`/`ConvergenceDeferred` OpenMLS rows (or
///   unclassified/pending rows) from `EpochId(0)`.
fn hydration_messages_sql(scan_floor: EpochId, ceiling: EpochId) -> (String, Vec<i64>) {
    let settled = [MessageState::Sent, MessageState::Processed]
        .iter()
        .map(|state| message_state_to_i64(*state).to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let pending = [
        MessageState::Created,
        MessageState::Retryable,
        MessageState::ConvergenceDeferred,
    ]
    .iter()
    .map(|state| message_state_to_i64(*state).to_string())
    .collect::<Vec<_>>()
    .join(", ");
    let unknown = format!("{OPENMLS_CONTENT_PENDING}, {OPENMLS_CONTENT_UNCLASSIFIED}");
    let mut arms = vec![
        format!(
            "SELECT insert_order FROM cgka_messages
             WHERE group_id = ?1 AND state IN ({settled})
               AND openmls_content IN ({unknown})"
        ),
        format!(
            "SELECT insert_order FROM cgka_messages
             WHERE group_id = ?1 AND state IN ({pending})
               AND openmls_content IN (
                   {OPENMLS_CONTENT_COMMIT}, {OPENMLS_CONTENT_PROPOSAL},
                   {OPENMLS_CONTENT_APPLICATION}, {unknown}
               )"
        ),
    ];
    let mut filter_epochs = Vec::new();
    if let Ok(from) = i64::try_from(scan_floor.0) {
        filter_epochs.extend([from, i64::try_from(ceiling.0).unwrap_or(i64::MAX)]);
        arms.push(format!(
            "SELECT insert_order FROM cgka_messages
             WHERE group_id = ?1 AND state IN ({settled})
               AND openmls_content IN ({OPENMLS_CONTENT_COMMIT}, {OPENMLS_CONTENT_PROPOSAL})
               AND openmls_epoch BETWEEN ?3 AND ?4"
        ));
    }
    // Keep record-epoch predicates on the outer primary-key lookup so all
    // `UNION ALL` arms stay covered by `idx_cgka_messages_group_state_openmls`
    // and never scan settled `OPENMLS_CONTENT_APPLICATION` rows.
    (
        format!(
            "SELECT {MESSAGE_COLUMNS} FROM cgka_messages
             WHERE insert_order IN ({})
               AND (
                   (state IN ({pending}) AND epoch >= 0)
                   OR (state IN ({settled}) AND epoch >= ?2)
               )
             ORDER BY insert_order",
            arms.join(" UNION ALL ")
        ),
        filter_epochs,
    )
}

/// `?N` placeholder list for a state `IN (...)` clause, numbered after the
/// fixed `?1` group-id and `?2` epoch parameters.
fn state_placeholders(states: &[MessageState]) -> String {
    (0..states.len())
        .map(|index| format!("?{}", index + 3))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Positional parameters matching [`state_placeholders`]: group id, epoch
/// floor, then one integer per requested state.
fn state_query_params(
    group_id: &GroupId,
    at_or_after_epoch: EpochId,
    states: &[MessageState],
) -> StorageResult<Vec<rusqlite::types::Value>> {
    let mut params = Vec::with_capacity(states.len() + 2);
    params.push(rusqlite::types::Value::Blob(group_id.as_slice().to_vec()));
    params.push(rusqlite::types::Value::Integer(epoch_to_i64(
        at_or_after_epoch,
    )?));
    params.extend(
        states
            .iter()
            .map(|state| rusqlite::types::Value::Integer(message_state_to_i64(*state))),
    );
    Ok(params)
}

/// Update normalized rows without reading or rewriting their payload. A legacy
/// row is decoded once and promoted atomically so subsequent state flips use
/// the scalar fast path.
///
/// Returns `Some((insert_order, group_id, epoch))` when a non-deferred row
/// transitioned into [`MessageState::PeelDeferred`] so the caller can also
/// advance its local deferred-peel cursor invalidation generation.
fn update_message_state_on_connection(
    conn: &rusqlite::Connection,
    id: &MessageId,
    new_state: MessageState,
) -> StorageResult<Option<(u64, GroupId, u64)>> {
    type StateUpdateRow = (i64, Vec<u8>, i64, i64, i64, i64);
    let (insert_order, group_id, epoch, previous_state, storage_format, openmls_content) = conn
        .query_row_cached(
            "SELECT insert_order, group_id, epoch, state, storage_format, openmls_content
             FROM cgka_messages WHERE id = ?1",
            params![id.as_slice()],
            |row| -> rusqlite::Result<StateUpdateRow> {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )
        .optional()
        .storage()?
        .ok_or(StorageError::NotFound)?;
    let deferred_state_i64 = message_state_to_i64(MessageState::PeelDeferred);
    let (changed, maybe_welcome, introduced_deferred) = if storage_format
        == NORMALIZED_MESSAGE_STORAGE_FORMAT
    {
        let changed = conn
            .execute_cached(
                "UPDATE cgka_messages
                     SET state = ?1,
                         deferred_peel = CASE WHEN ?1 = ?2 THEN deferred_peel ELSE NULL END
                     WHERE id = ?3",
                params![
                    message_state_to_i64(new_state),
                    deferred_state_i64,
                    id.as_slice(),
                ],
            )
            .storage()?;
        let introduced =
            if new_state == MessageState::PeelDeferred && previous_state != deferred_state_i64 {
                Some((
                    i64_to_u64(insert_order)?,
                    GroupId::new(group_id),
                    i64_to_u64(epoch)?,
                ))
            } else {
                None
            };
        (
            changed,
            matches!(
                openmls_content,
                OPENMLS_CONTENT_NONE | OPENMLS_CONTENT_PENDING
            ),
            introduced,
        )
    } else if storage_format == 1 {
        let columns = conn
            .query_row_cached(
                &format!("SELECT {MESSAGE_COLUMNS} FROM cgka_messages WHERE id = ?1"),
                params![id.as_slice()],
                message_columns,
            )
            .storage()?;
        let mut record = decode_message_columns(columns)?;
        let was_deferred = record.state == MessageState::PeelDeferred;
        record.state = new_state;
        if new_state != MessageState::PeelDeferred {
            record.deferred_peel = None;
        }
        let maybe_welcome = openmls_content_columns(&record.payload).0 == OPENMLS_CONTENT_NONE;
        put_message_on_connection(conn, None, &record)?;
        let introduced = if new_state == MessageState::PeelDeferred && !was_deferred {
            Some((i64_to_u64(insert_order)?, record.group_id, record.epoch.0))
        } else {
            None
        };
        (1, maybe_welcome, introduced)
    } else {
        return Err(StorageError::Serialization(format!(
            "unsupported message storage format {storage_format}"
        )));
    };
    if changed == 0 {
        return Err(StorageError::NotFound);
    }
    if introduced_deferred.is_some() {
        // Advance `cgka_openmls_write_epoch` in the same transaction so
        // sibling connections invalidate any settled deferred-peel cursor
        // and atomic tail check when a row transitions into `PeelDeferred`.
        conn.execute_cached(
            "UPDATE cgka_openmls_write_epoch SET generation = generation + 1 WHERE singleton = 1",
            [],
        )
        .storage()?;
    }
    if new_state == MessageState::Processed && maybe_welcome {
        super::maintenance::compact_completed_welcome_fanout_on_connection(conn, id)?;
    }
    Ok(introduced_deferred)
}

/// Delete a protocol message and its not-yet-acknowledged application event on
/// the same connection/transaction so neither row can outlive the other.
fn delete_message_on_connection(conn: &rusqlite::Connection, id: &MessageId) -> StorageResult<()> {
    conn.execute_cached(
        "DELETE FROM pending_application_authority WHERE message_id = ?1",
        params![id.as_slice()],
    )
    .storage()?;

    conn.execute_cached(
        "DELETE FROM pending_application_events WHERE message_id = ?1",
        params![id.as_slice()],
    )
    .storage()?;
    conn.execute_cached(
        "DELETE FROM cgka_messages WHERE id = ?1",
        params![id.as_slice()],
    )
    .storage()?;
    Ok(())
}

fn put_processed_transport_id_on_connection(
    conn: &rusqlite::Connection,
    group_id: &GroupId,
    transport_id: &MessageId,
) -> StorageResult<()> {
    conn.execute_cached(
        "INSERT OR IGNORE INTO cgka_processed_transport_ids (id, group_id)
         VALUES (?1, ?2)",
        params![transport_id.as_slice(), group_id.as_slice()],
    )
    .storage()?;
    let stored_group_id = conn
        .query_row_cached(
            "SELECT group_id FROM cgka_processed_transport_ids WHERE id = ?1",
            params![transport_id.as_slice()],
            |row| row.get::<_, Vec<u8>>(0),
        )
        .storage()?;
    if stored_group_id != group_id.as_slice() {
        return Err(StorageError::Backend(
            "processed transport id is already assigned to another group".to_owned(),
        ));
    }
    Ok(())
}

fn pending_authority_upgrade(existing: &[u8], incoming: &GroupEvent) -> StorageResult<bool> {
    let mut existing: GroupEvent = deserialize(existing)?;
    if let (
        GroupEvent::MessageReceived {
            authority: old,
            retention: old_retention,
            ..
        },
        GroupEvent::MessageReceived {
            authority: Some(new),
            retention: new_retention,
            ..
        },
    ) = (&mut existing, incoming)
        && old.is_none()
    {
        *old = Some(*new);
        if old_retention.is_none() {
            *old_retention = *new_retention;
        }
        return Ok(&existing == incoming);
    }
    Ok(false)
}

#[cfg(test)]
#[path = "messages/openmls_content_tests.rs"]
mod openmls_content_tests;

#[cfg(test)]
mod tests {
    use super::INGRESS_DEDUP_MARKER_CAPACITY;
    use crate::base::test_support::{gid, mid, sample_group, sample_message};
    use crate::{SqliteAccountStorage, serialize};
    use cgka_traits::engine::GroupEvent;
    use cgka_traits::message::{DeferredPeelLifecycle, MessageRecord, MessageState};
    use cgka_traits::storage::{
        GroupStorage, MessageStorage, StorageError, StorageProvider, StorageResult,
    };
    use cgka_traits::types::{EpochId, MessageId};
    use rusqlite::params;

    fn app_store(epoch: u64) -> SqliteAccountStorage {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store
            .app_storage()
            .ensure_account_projection("app-owner")
            .unwrap();
        store.put_group(&sample_group(gid(1), epoch, 0)).unwrap();
        store
    }

    fn put_deferred(store: &SqliteAccountStorage, id: MessageId, epoch: u64) -> MessageRecord {
        let mut record = sample_message(id, gid(1), epoch);
        record.state = MessageState::PeelDeferred;
        store.put_message(&record).unwrap();
        record
    }

    fn stalled_epochs(store: &SqliteAccountStorage) -> Vec<u64> {
        store
            .app_storage()
            .pending_epoch_backfill_intents()
            .unwrap()
            .into_iter()
            .map(|intent| intent.stalled_epoch)
            .collect()
    }

    fn count_rows(store: &SqliteAccountStorage, table: &str) -> i64 {
        store
            .lock()
            .unwrap()
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap()
    }

    fn insert_legacy(
        store: &SqliteAccountStorage,
        id: &MessageId,
        epoch: i64,
        state: i64,
        record: &[u8],
    ) {
        store
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO cgka_messages (id, group_id, epoch, state, record)
             VALUES (?1, ?2, ?3, ?4, ?5)",
                params![id.as_slice(), gid(1).as_slice(), epoch, state, record],
            )
            .unwrap();
    }

    fn peel_lifecycle(attempts: u32, fingerprint: u8) -> DeferredPeelLifecycle {
        DeferredPeelLifecycle {
            first_observed_wall_ms: 10_000,
            wall_high_water_ms: 10_400,
            clock_instance_id: 7,
            residence_deadline_monotonic_ms: 2_000,
            residence_deadline_wall_ms: 11_000,
            distinct_context_attempts: attempts,
            last_context_fingerprint: Some([fingerprint; 32]),
            live_context_attempts: attempts,
            last_live_context_fingerprint: Some([fingerprint; 32]),
        }
    }

    #[test]
    fn state_filtered_visitor_stops_before_reading_remaining_payloads() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        let mut expected = Vec::new();
        for index in 0_u64..128 {
            let mut record = sample_message(
                MessageId::new(index.to_be_bytes().to_vec()),
                gid(1),
                index % 3,
            );
            record.state = if index % 2 == 0 {
                MessageState::Created
            } else {
                MessageState::Processed
            };
            record.payload = vec![0x5a; 4096];
            if record.state == MessageState::Created && record.epoch.0 >= 1 {
                expected.push(record.id.clone());
            }
            store.put_message(&record).unwrap();
        }
        super::FULL_MESSAGE_READS.with(|stats| stats.set((0, 0)));
        let mut visited = Vec::new();
        let visit = |visited: &mut Vec<MessageId>, keep_going| {
            store
                .visit_messages_in_states(
                    &gid(1),
                    &[MessageState::Created],
                    EpochId(1),
                    &mut |record| {
                        visited.push(record.id);
                        keep_going
                    },
                )
                .unwrap();
        };
        visit(&mut visited, false);
        assert_eq!(visited, expected[..1]);
        assert_eq!(
            super::FULL_MESSAGE_READS.with(|stats| stats.get()),
            (1, 4096)
        );
        visited.clear();
        visit(&mut visited, true);
        assert_eq!(visited, expected);
        store
            .visit_messages_in_states(&gid(1), &[], EpochId(0), &mut |_| {
                panic!("empty filter visited a row")
            })
            .unwrap();
    }

    #[test]
    fn released_transport_receipt_journal_does_not_limit_standalone_engine_lifetime() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        // Exercise more distinct releases than the app journal can retain.
        // This database has no app owner and consequently no journal consumer.
        store
            .with_transaction(|storage| -> StorageResult<()> {
                for id in 0..=super::RELEASED_TRANSPORT_RECEIPT_CAPACITY {
                    let mut record =
                        sample_message(MessageId::new(id.to_be_bytes().to_vec()), gid(1), 0);
                    record.state = MessageState::PeelDeferred;
                    storage.put_message(&record)?;
                    storage.release_message_for_replay(&record)?;
                    assert!(matches!(
                        storage.get_message(&record.id),
                        Err(StorageError::NotFound)
                    ));
                }
                Ok(())
            })
            .unwrap();
        assert!(
            store
                .consume_released_transport_receipts()
                .unwrap()
                .is_empty()
        );
        assert!(
            store
                .app_storage()
                .pending_epoch_backfill_intents()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn released_transport_receipt_journal_tracks_app_without_persisted_receipts() {
        let store = app_store(0);
        let record = put_deferred(&store, mid(1), 0);
        // Neither receipt table has ever been populated. Ownership alone must
        // preserve the evidence needed by an app with unsaved seen entries.
        store.release_message_for_replay(&record).unwrap();
        assert_eq!(
            store.consume_released_transport_receipts().unwrap(),
            vec![record.id]
        );
    }

    /// Release and consume each commit their effects: the second connection
    /// reads the journal the first wrote, and the first reads the recovery
    /// intent and cleared receipts the second's consume left behind.
    #[test]
    fn released_transport_receipts_are_committed_and_retire_both_receipt_stores() {
        use crate::protocol::storage::write_contention::SharedDatabase;

        let db = SharedDatabase::new();
        let (releaser, consumer) = (db.open(), db.open());
        releaser
            .app_storage()
            .ensure_account_projection("app-owner")
            .unwrap();
        releaser.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        let record = put_deferred(&releaser, MessageId::new(vec![42; 32]), 3);
        let seed_receipts = |store: &SqliteAccountStorage| {
            let conn = store.lock().unwrap();
            conn.execute(
                "INSERT INTO seen_events(event_id, seen_at) VALUES (?1, 1)",
                params![hex::encode(record.id.as_slice())],
            )
            .unwrap();
            conn.execute("INSERT INTO transport_reconciliation_items(route_kind, route_id, event_id, created_at)
                VALUES(1, ?1, ?2, 1)", params![vec![9_u8; 32], record.id.as_slice()]).unwrap();
        };
        let receipt_rows = |store: &SqliteAccountStorage| {
            ["seen_events", "transport_reconciliation_items"].map(|table| count_rows(store, table))
        };
        seed_receipts(&releaser);
        releaser.release_message_for_replay(&record).unwrap();
        assert!(matches!(
            consumer.get_message(&record.id),
            Err(StorageError::NotFound)
        ));
        assert_eq!(receipt_rows(&consumer), [0, 0]);
        // Model an old app checkpoint before it has consumed the release.
        seed_receipts(&releaser);
        assert_eq!(
            consumer.consume_released_transport_receipts().unwrap(),
            vec![record.id.clone()]
        );
        assert_eq!(
            releaser
                .app_storage()
                .pending_epoch_backfill_intents()
                .unwrap()
                .len(),
            1,
            "death after journal acknowledgement must not lose recovery intent"
        );
        assert_eq!(receipt_rows(&releaser), [0, 0]);
        assert!(
            releaser
                .consume_released_transport_receipts()
                .unwrap()
                .is_empty()
        );
    }

    /// 0.18 and 0.19 journaled the release of traffic that may predate this
    /// copy's Welcome with `stall_evidence = 0` (mdk#3536). A row left
    /// unconsumed across the upgrade still hands its id back, but arms an epoch
    /// gap only once the message is released again.
    #[test]
    fn an_older_versions_release_without_stall_evidence_arms_no_epoch_gap() {
        for released_again in [false, true] {
            let store = app_store(5);
            let id = MessageId::new(vec![1; 32]);
            let release = |epoch| {
                let record = put_deferred(&store, id.clone(), epoch);
                store.release_message_for_replay(&record).unwrap();
            };
            release(3);
            store
                .lock()
                .unwrap()
                .execute(
                    "UPDATE cgka_released_transport_receipts SET stall_evidence = 0",
                    [],
                )
                .unwrap();
            if released_again {
                release(4);
            }
            assert_eq!(
                store.consume_released_transport_receipts().unwrap(),
                vec![id.clone()]
            );
            let expected: &[u64] = if released_again { &[4] } else { &[] };
            assert_eq!(stalled_epochs(&store), expected);
        }
    }

    #[test]
    fn released_transport_receipt_transaction_rolls_back_with_raw_bytes() {
        let store = app_store(0);
        let record = put_deferred(&store, mid(1), 0);
        let result: StorageResult<()> = store.with_transaction(|storage| {
            storage.release_message_for_replay(&record)?;
            Err(StorageError::Backend("injected interruption".into()))
        });
        assert!(
            matches!(&result, Err(StorageError::Backend(message)) if message == "injected interruption"),
            "{result:?}"
        );
        assert_eq!(store.get_message(&record.id).unwrap(), record);
        assert!(
            store
                .consume_released_transport_receipts()
                .unwrap()
                .is_empty()
        );
        store.release_message_for_replay(&record).unwrap();
        store
            .lock()
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER fail_release_ack BEFORE DELETE ON
            cgka_released_transport_receipts BEGIN SELECT RAISE(ABORT, 'injected ack failure'); END;",
            )
            .unwrap();
        let consumed = store.consume_released_transport_receipts();
        assert!(
            matches!(&consumed, Err(StorageError::Backend(message)) if message.contains("injected ack failure")),
            "{consumed:?}"
        );
        assert!(
            store
                .app_storage()
                .pending_epoch_backfill_intents()
                .unwrap()
                .is_empty()
        );
        store
            .lock()
            .unwrap()
            .execute_batch("DROP TRIGGER fail_release_ack;")
            .unwrap();
        assert_eq!(
            store.consume_released_transport_receipts().unwrap(),
            vec![record.id]
        );
    }

    #[test]
    fn released_transport_receipt_capacity_never_drops_replay_evidence_or_raw_bytes() {
        let store = app_store(0);
        store
            .with_transaction(|storage| -> StorageResult<()> {
                let conn = storage.lock()?;
                for id in 0_u64..8192 {
                    conn.execute(
                        "INSERT INTO cgka_released_transport_receipts(id, group_id, epoch)
                    VALUES(?1, ?2, 0)",
                        params![id.to_be_bytes().as_slice(), gid(1).as_slice()],
                    )
                    .unwrap();
                }
                Ok(())
            })
            .unwrap();
        let record = sample_message(mid(42), gid(1), 0);
        store.put_message(&record).unwrap();
        assert!(
            matches!(store.release_message_for_replay(&record), Err(StorageError::Backend(reason)) if reason == "released transport receipt journal is full")
        );
        assert_eq!(store.get_message(&record.id).unwrap(), record);
        assert_eq!(count_rows(&store, "cgka_released_transport_receipts"), 8192);
        let existing = sample_message(MessageId::new(42_u64.to_be_bytes().to_vec()), gid(1), 1);
        store.put_message(&existing).unwrap();
        store.release_message_for_replay(&existing).unwrap();
        assert!(matches!(
            store.get_message(&existing.id),
            Err(StorageError::NotFound)
        ));
        let epoch: i64 = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT epoch FROM cgka_released_transport_receipts WHERE id = ?1",
                [existing.id.as_slice()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(epoch, 1);
        assert_eq!(count_rows(&store, "cgka_released_transport_receipts"), 8192);
        store.delete_group(&gid(1)).unwrap();
        assert!(
            store
                .consume_released_transport_receipts()
                .unwrap()
                .is_empty(),
            "account group deletion must retire its release journal"
        );
    }

    #[test]
    fn deferred_metadata_does_not_read_normalized_payloads() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        let mut expected = Vec::new();
        for id in [9, 2, 7] {
            let mut message = sample_message(mid(id), gid(1), u64::from(id));
            message.state = MessageState::PeelDeferred;
            message.payload = vec![id; 16 * 1024];
            expected.push(cgka_traits::message::DeferredMessageMetadata::from(
                message.clone(),
            ));
            store.put_message(&message).unwrap();
        }
        store
            .put_message(&sample_message(mid(3), gid(1), 0))
            .unwrap();
        use rusqlite::trace::{TraceEvent, TraceEventCodes};
        use rusqlite::types::ValueRef;
        use std::sync::{Arc, Mutex};

        let queries = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&queries);
        store
            .lock()
            .unwrap()
            .trace_v2(
                TraceEventCodes::SQLITE_TRACE_ROW,
                Some(move |event: TraceEvent<'_>| {
                    if let TraceEvent::Row(stmt) = event {
                        let mut queries = captured.lock().unwrap();
                        let sql = stmt.expanded_sql().unwrap();
                        if queries.last() != Some(&sql) {
                            queries.push(sql);
                        }
                    }
                }),
            )
            .unwrap();
        super::FULL_MESSAGE_READS.with(|stats| stats.set((0, 0)));
        assert_eq!(
            store.list_deferred_message_metadata(&gid(1)).unwrap(),
            expected
        );
        assert_eq!(
            super::FULL_MESSAGE_READS.with(|stats| stats.get()),
            (0, 0),
            "scheduler metadata must not materialize normalized message payloads"
        );
        let metadata_queries = std::mem::take(&mut *queries.lock().unwrap());
        let full = store.get_message(&mid(9)).unwrap();
        let mut conn = store.lock().unwrap();
        conn.trace_v2(TraceEventCodes::empty(), None::<fn(TraceEvent<'_>)>)
            .unwrap();
        let largest_blob = |statements: &[String]| {
            let mut largest = 0;
            for sql in statements {
                let mut stmt = conn.prepare(sql).unwrap();
                let mut rows = stmt.query([]).unwrap();
                while let Some(row) = rows.next().unwrap() {
                    for i in 0..row.as_ref().column_count() {
                        if let ValueRef::Blob(bytes) = row.get_ref(i).unwrap() {
                            largest = largest.max(bytes.len());
                        }
                    }
                }
            }
            largest
        };
        assert_eq!(largest_blob(&queries.lock().unwrap()), full.payload.len());
        assert_eq!(largest_blob(&metadata_queries), gid(1).as_slice().len());
    }

    #[test]
    fn deferred_metadata_reads_legacy_and_normalized_rows_alike() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        store.put_group(&sample_group(gid(2), 0, 0)).unwrap();
        let mut expected = Vec::new();
        for (index, id) in [9, 2, 7].into_iter().enumerate() {
            let mut message = sample_message(mid(id), gid(1), u64::from(id));
            message.state = MessageState::PeelDeferred;
            message.payload = vec![id; 1024 + index];
            message.deferred_peel = Some(peel_lifecycle(index as u32, id));
            if index == 1 {
                insert_legacy(
                    &store,
                    &message.id,
                    message.epoch.0 as i64,
                    super::message_state_to_i64(message.state),
                    &serialize(&message).unwrap(),
                );
            } else {
                store.put_message(&message).unwrap();
            }
            expected.push(cgka_traits::message::DeferredMessageMetadata::from(message));
        }
        let mut unrelated = sample_message(mid(4), gid(2), 0);
        unrelated.state = MessageState::PeelDeferred;
        store.put_message(&unrelated).unwrap();
        assert_eq!(
            store.list_deferred_message_metadata(&gid(1)).unwrap(),
            expected
        );
        store.promote_legacy_message_rows(2).unwrap();
        assert_eq!(
            store.list_deferred_message_metadata(&gid(1)).unwrap(),
            expected
        );
        store
            .update_message_state(&mid(2), MessageState::Processed)
            .unwrap();
        expected.remove(1);
        assert_eq!(
            store.list_deferred_message_metadata(&gid(1)).unwrap(),
            expected
        );
    }

    /// Compare full-row preparation with metadata preparation in the same
    /// encrypted database. Logical bytes exclude SQLite pages and cache effects.
    #[test]
    #[ignore = "explicit encrypted-storage preparation benchmark"]
    fn deferred_metadata_file_backed_benchmark() {
        crate::base::connection::use_production_storage_for_test_process();
        let mut measurements = Vec::new();
        for processed in [0, 4096] {
            for deferred in [0, 64, 512, 2048] {
                let dir = tempfile::tempdir().unwrap();
                let path = dir.path().join("preparation.db");
                let key = crate::SqlCipherKey::raw([0x84; 32]);
                let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
                store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
                store
                    .with_transaction(|tx| {
                        for index in 0..processed + deferred {
                            let mut message = sample_message(
                                cgka_traits::MessageId::new((index as u64).to_be_bytes().to_vec()),
                                gid(1),
                                (index % 17) as u64,
                            );
                            message.state = if index < processed {
                                MessageState::Processed
                            } else {
                                MessageState::PeelDeferred
                            };
                            message.payload = vec![0x71; 4096];
                            if index >= processed {
                                message.deferred_peel = Some(DeferredPeelLifecycle {
                                    first_observed_wall_ms: 10_000,
                                    wall_high_water_ms: 10_400,
                                    clock_instance_id: 7,
                                    residence_deadline_monotonic_ms: 2_000,
                                    residence_deadline_wall_ms: 11_000,
                                    distinct_context_attempts: 3,
                                    last_context_fingerprint: Some([0xA5; 32]),
                                    live_context_attempts: 3,
                                    last_live_context_fingerprint: Some([0xA5; 32]),
                                });
                            }
                            tx.put_message(&message)?;
                        }
                        Ok::<_, StorageError>(())
                    })
                    .unwrap();
                let mut timings = [std::time::Duration::ZERO; 2];
                let mut full_reads = [(0, 0); 2];
                for repetition in 0..12 {
                    for mode in [repetition % 2, 1 - repetition % 2] {
                        super::FULL_MESSAGE_READS.with(|stats| stats.set((0, 0)));
                        let start = std::time::Instant::now();
                        let count = if mode == 0 {
                            store
                                .list_messages_in_states(
                                    &gid(1),
                                    &[MessageState::PeelDeferred],
                                    EpochId(0),
                                )
                                .unwrap()
                                .len()
                        } else {
                            store.list_deferred_message_metadata(&gid(1)).unwrap().len()
                        };
                        assert_eq!(count, deferred);
                        if repetition >= 2 {
                            timings[mode] += start.elapsed();
                            full_reads[mode] = super::FULL_MESSAGE_READS.with(|stats| stats.get());
                        }
                    }
                }
                measurements.push(serde_json::json!({
                    "processed": processed, "deferred": deferred,
                    "payload_bytes": 4096, "epochs": 17, "samples": 10,
                    "full_avg_us": timings[0].as_micros() / 10,
                    "metadata_avg_us": timings[1].as_micros() / 10,
                    "full_rows": full_reads[0].0, "full_blob_bytes": full_reads[0].1,
                    "metadata_full_rows": full_reads[1].0,
                    "metadata_full_blob_bytes": full_reads[1].1,
                }));
                store.close().unwrap();
                assert_ne!(&std::fs::read(&path).unwrap()[..16], b"SQLite format 3\0");
            }
        }
        if let Some(path) = std::env::var_os("MDK_DEFERRED_PREPARATION_BENCHMARK_OUT") {
            fs_private::write_private(
                std::path::Path::new(&path),
                &serde_json::to_vec_pretty(&measurements).unwrap(),
            )
            .unwrap();
        }
    }

    fn application_event(message_id: cgka_traits::MessageId) -> GroupEvent {
        super::super::message_event(gid(1), message_id, 0)
    }

    /// The `state` column holds a fixed integer per state. Older databases and
    /// snapshots carry these values, so swapping two in both directions of
    /// the codec would still round-trip through the API but misread every
    /// stored row.
    #[test]
    fn message_states_persist_as_their_pinned_integers() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        let message = sample_message(mid(1), gid(1), 0);
        store.put_message(&message).unwrap();
        for (state, stored) in [
            (MessageState::Sent, 0),
            (MessageState::Created, 1),
            (MessageState::Processed, 2),
            (MessageState::Failed, 3),
            (MessageState::Retryable, 4),
            (MessageState::EpochInvalidated, 5),
            (MessageState::PeelDeferred, 6),
            (MessageState::ConvergenceDeferred, 7),
        ] {
            store.update_message_state(&message.id, state).unwrap();
            let column: i64 = store
                .lock()
                .unwrap()
                .query_row(
                    "SELECT state FROM cgka_messages WHERE id = ?1",
                    params![message.id.as_slice()],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(column, stored, "{state:?}");
            assert_eq!(store.get_message(&message.id).unwrap().state, state);
        }
    }

    #[cfg(feature = "storage-format-benchmarks")]
    #[test]
    fn storage_format_bench_sizes_accepts_legacy_message_rows() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let group = sample_group(gid(1), 0, 0);
        let message = sample_message(mid(1), group.id.clone(), 0);
        let record = serialize(&message).unwrap();
        store.put_group(&group).unwrap();
        insert_legacy(&store, &message.id, 0, 0, &record);
        store
            .create_group_snapshot(&group.id, "legacy-size")
            .unwrap();

        let sizes = store
            .storage_format_bench_sizes(&group.id, &message.id)
            .expect("legacy row size is defined");
        assert_eq!(
            sizes.message_value_bytes,
            u64::try_from(message.id.as_slice().len() + group.id.as_slice().len() + record.len())
                .unwrap()
        );
        assert!(sizes.largest_snapshot_bytes > 0);
    }

    #[test]
    fn normalized_row_keeps_payload_out_of_state_updates() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        let message = sample_message(mid(1), gid(1), 0);
        store.put_message(&message).unwrap();

        let read_payload = || -> (i64, bool, Vec<u8>) {
            store
                .lock()
                .unwrap()
                .query_row(
                    "SELECT storage_format, record IS NULL, payload
                 FROM cgka_messages WHERE id = ?1",
                    rusqlite::params![message.id.as_slice()],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .unwrap()
        };
        store.lock().unwrap().execute_batch(
            "CREATE TEMP TRIGGER reject_payload_update BEFORE UPDATE OF payload ON cgka_messages
             BEGIN SELECT RAISE(ABORT, 'state update targeted payload'); END;",
        ).unwrap();
        let before = read_payload();
        assert_eq!(before, (2, true, message.payload.clone()));

        store
            .update_message_state(&message.id, MessageState::Processed)
            .unwrap();
        assert_eq!(
            store.get_message(&message.id).unwrap().state,
            MessageState::Processed
        );
        let after = read_payload();
        assert_eq!(after, before, "state update must not rewrite payload bytes");
    }

    #[test]
    fn legacy_row_reads_and_promotes_on_state_update() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        let message = sample_message(mid(1), gid(1), 0);
        insert_legacy(&store, &message.id, 0, 1, &serialize(&message).unwrap());
        assert_eq!(store.get_message(&message.id).unwrap(), message);

        store
            .update_message_state(&message.id, MessageState::Processed)
            .unwrap();
        let promoted = store.get_message(&message.id).unwrap();
        assert_eq!(promoted.state, MessageState::Processed);
        assert_eq!(promoted.payload, message.payload);
        let format: (i64, bool, bool) = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT storage_format, record IS NULL, payload IS NOT NULL
                 FROM cgka_messages WHERE id = ?1",
                rusqlite::params![message.id.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(format, (2, true, true));
    }

    #[test]
    fn bounded_legacy_promotion_converges_in_atomic_batches() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        for index in 1..=3 {
            let message = sample_message(mid(index), gid(1), 0);
            insert_legacy(&store, &message.id, 0, 1, &serialize(&message).unwrap());
        }

        for (promoted, has_more) in [(2, true), (1, false), (0, false)] {
            assert_eq!(
                store.promote_legacy_message_rows(2).unwrap(),
                super::MessageFormatPromotionProgress { promoted, has_more }
            );
        }
    }

    #[test]
    fn malformed_legacy_promotion_rolls_back_the_whole_batch() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        let valid = sample_message(mid(1), gid(1), 0);
        for (id, record) in [
            (mid(1), serialize(&valid).unwrap()),
            (mid(2), b"not-json".to_vec()),
        ] {
            insert_legacy(&store, &id, 0, 1, &record);
        }

        assert!(matches!(
            store.promote_legacy_message_rows(2),
            Err(StorageError::Serialization(_))
        ));
        let legacy_count: i64 = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT count(*) FROM cgka_messages WHERE storage_format = 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(legacy_count, 2);
    }

    #[test]
    fn deferred_peel_lifecycle_round_trips_and_clears_on_retirement() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        let mut message = sample_message(mid(1), gid(1), 0);
        message.state = MessageState::PeelDeferred;
        message.deferred_peel = Some(peel_lifecycle(3, 0xA5));
        store.put_message(&message).unwrap();
        assert_eq!(store.get_message(&message.id).unwrap(), message);

        store
            .update_message_state(&message.id, MessageState::Processed)
            .unwrap();
        let updated = store.get_message(&message.id).unwrap();
        assert_eq!(updated.state, MessageState::Processed);
        assert_eq!(updated.deferred_peel, None);
    }

    #[test]
    fn deleted_message_id_can_be_inserted_again() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        let message = sample_message(mid(1), gid(1), 0);
        store.put_message(&message).unwrap();
        store
            .put_pending_application_event(&application_event(message.id.clone()))
            .unwrap();

        store.delete_message(&message.id).unwrap();
        assert!(matches!(
            store.get_message(&message.id),
            Err(StorageError::NotFound)
        ));
        assert!(store.list_pending_application_events().unwrap().is_empty());

        store.put_message(&message).unwrap();
        assert_eq!(store.get_message(&message.id).unwrap(), message);
    }

    #[test]
    fn ingress_prune_query_work() {
        use rusqlite::trace::{TraceEvent, TraceEventCodes};
        use rusqlite::{StatementStatus, params};
        use std::sync::Mutex;

        static PRUNE_SQL: Mutex<String> = Mutex::new(String::new());
        let store = SqliteAccountStorage::in_memory().unwrap();
        {
            let mut conn = store.lock().unwrap();
            // Sparse keys catch incorrect cutoffs based on MAX(rowid) - capacity.
            conn.execute(
                "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x < ?1)
                 INSERT INTO cgka_ingress_dedup(insert_order, id)
                 SELECT x*3, CAST(printf('%032x', x) AS BLOB) FROM n",
                params![INGRESS_DEDUP_MARKER_CAPACITY],
            )
            .unwrap();
            conn.trace_v2(
                TraceEventCodes::SQLITE_TRACE_PROFILE,
                Some(|event: TraceEvent<'_>| {
                    let TraceEvent::Profile(statement, _) = event else {
                        return;
                    };
                    if statement
                        .sql()
                        .starts_with("DELETE FROM cgka_ingress_dedup")
                    {
                        *PRUNE_SQL.lock().unwrap() = statement.sql().into_owned();
                    }
                }),
            )
            .unwrap();
        }
        let id = mid(42);
        store.put_ingress_dedup_marker(&id).unwrap();
        store.put_ingress_dedup_marker(&id).unwrap();
        let mut conn = store.lock().unwrap();
        conn.trace_v2(TraceEventCodes::empty(), None::<fn(TraceEvent<'_>)>)
            .unwrap();
        let bounds: (i64, i64) = conn
            .query_row(
                "SELECT count(*), min(insert_order) FROM cgka_ingress_dedup",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(bounds, (INGRESS_DEDUP_MARKER_CAPACITY, 6));
        conn.execute(
            "INSERT INTO cgka_ingress_dedup(id) VALUES (?1)",
            params![mid(43).as_slice()],
        )
        .unwrap();
        let production_sql = PRUNE_SQL.lock().unwrap().clone();
        assert!(!production_sql.is_empty());
        let legacy_sql = "DELETE FROM cgka_ingress_dedup WHERE insert_order NOT IN (
            SELECT insert_order FROM cgka_ingress_dedup ORDER BY insert_order DESC LIMIT ?1)";
        let mut measurements = Vec::new();
        for sql in [legacy_sql, production_sql.as_str()] {
            let mut statement = conn.prepare(sql).unwrap();
            let start = std::time::Instant::now();
            for _ in 0..20 {
                conn.execute_batch("SAVEPOINT bench").unwrap();
                assert_eq!(
                    statement
                        .execute(params![INGRESS_DEDUP_MARKER_CAPACITY])
                        .unwrap(),
                    1
                );
                conn.execute_batch("ROLLBACK TO bench; RELEASE bench")
                    .unwrap();
            }
            measurements.push((
                statement.get_status(StatementStatus::VmStep) / 20,
                start.elapsed() / 20,
            ));
        }
        assert!(
            measurements[0].0 > measurements[1].0 * 5,
            "ingress prune capacity={INGRESS_DEDUP_MARKER_CAPACITY}: old={:?}, new={:?} (VM steps, elapsed)",
            measurements[0],
            measurements[1]
        );
    }

    #[test]
    fn pending_replay_query_work() {
        use rusqlite::StatementStatus;
        use rusqlite::trace::{TraceEvent, TraceEventCodes};
        use std::sync::Mutex;
        use std::time::Instant;

        // Measure the statement production runs, captured from a real listing.
        static LISTING_SQL: Mutex<String> = Mutex::new(String::new());
        let store = SqliteAccountStorage::in_memory().unwrap();
        store
            .lock()
            .unwrap()
            .trace_v2(
                TraceEventCodes::SQLITE_TRACE_PROFILE,
                Some(|event: TraceEvent<'_>| {
                    let TraceEvent::Profile(statement, _) = event else {
                        return;
                    };
                    let sql = statement.sql();
                    if sql.starts_with("SELECT") && sql.contains("FROM pending_application_events")
                    {
                        *LISTING_SQL.lock().unwrap() = sql.into_owned();
                    }
                }),
            )
            .unwrap();
        assert!(store.list_pending_application_events().unwrap().is_empty());
        let mut conn = store.lock().unwrap();
        conn.trace_v2(TraceEventCodes::empty(), None::<fn(TraceEvent<'_>)>)
            .unwrap();
        let production_sql = LISTING_SQL.lock().unwrap().clone();
        assert!(!production_sql.is_empty());

        conn.execute_batch(
            "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x < 4096)
             INSERT INTO pending_application_events(message_id, group_id, message_insert_order, record)
             SELECT randomblob(16), randomblob(16), x, randomblob(128) FROM n",
        )
        .unwrap();
        conn.execute_batch("DROP INDEX idx_pending_application_events_order")
            .unwrap();
        let mut measurements = Vec::new();
        for index in 0..2 {
            if index == 1 {
                conn.execute_batch(
                    "CREATE INDEX idx_pending_application_events_order
                     ON pending_application_events(message_insert_order, message_id)",
                )
                .unwrap();
            }
            let mut statement = conn.prepare(&production_sql).unwrap();
            let start = Instant::now();
            for _ in 0..20 {
                let rows = statement
                    .query_map([], |row| row.get::<_, Vec<u8>>(0))
                    .unwrap();
                assert_eq!(
                    rows.collect::<rusqlite::Result<Vec<_>>>().unwrap().len(),
                    4096
                );
            }
            measurements.push((
                statement.get_status(StatementStatus::VmStep) / 20,
                start.elapsed() / 20,
            ));
            if index == 1 {
                assert_eq!(statement.get_status(StatementStatus::Sort), 0);
            }
        }
        assert!(
            measurements[1].0 * 2 < measurements[0].0,
            "pending application order: old={:?}, new={:?} (VM steps, elapsed)",
            measurements[0],
            measurements[1]
        );
    }

    #[test]
    fn processed_transport_ids_survive_marker_capacity_churn_and_cascade() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let group = sample_group(gid(1), 0, 0);
        store.put_group(&group).unwrap();

        let processed_ids = (0..=INGRESS_DEDUP_MARKER_CAPACITY)
            .map(|index| indexed_id(0xa1, index))
            .collect::<Vec<_>>();
        for id in &processed_ids {
            store.put_processed_transport_id(&group.id, id).unwrap();
        }

        let bounded_ids = (0..=INGRESS_DEDUP_MARKER_CAPACITY)
            .map(|index| indexed_id(0xb2, index))
            .collect::<Vec<_>>();
        for id in &bounded_ids {
            store.put_ingress_dedup_marker(id).unwrap();
        }
        // A repeated marker is idempotent, not a uniqueness failure.
        store
            .put_ingress_dedup_marker(bounded_ids.last().unwrap())
            .unwrap();

        assert!(
            store.has_processed_transport_id(&processed_ids[0]).unwrap(),
            "processed wrapper evidence must survive beyond the bounded marker capacity"
        );
        assert!(
            !store.has_ingress_dedup_marker(&bounded_ids[0]).unwrap(),
            "the hostile/unassociated marker pool must remain bounded"
        );
        assert!(
            store
                .has_ingress_dedup_marker(bounded_ids.last().unwrap())
                .unwrap()
        );

        store.delete_group(&group.id).unwrap();
        assert!(
            !store.has_processed_transport_id(&processed_ids[0]).unwrap(),
            "processed wrapper evidence must cascade with its owning group"
        );
    }

    #[test]
    fn processed_transport_id_conflict_rolls_back_canonical_message_admission() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let first_group = sample_group(gid(1), 0, 0);
        let second_group = sample_group(gid(2), 0, 0);
        store.put_group(&first_group).unwrap();
        store.put_group(&second_group).unwrap();
        let transport_id = indexed_id(0xc3, 0);
        store
            .put_processed_transport_id(&first_group.id, &transport_id)
            .unwrap();
        let message = sample_message(indexed_id(0xd4, 0), second_group.id.clone(), 0);

        let result: StorageResult<()> = store.with_transaction(|storage| {
            storage.put_message(&message)?;
            storage.put_processed_transport_id(&second_group.id, &transport_id)
        });

        // The conflict, not a nested-transaction failure in `put_message`:
        // the message write joined the transaction and rolled back with it.
        assert!(
            matches!(
                &result,
                Err(StorageError::Backend(message))
                    if message == "processed transport id is already assigned to another group"
            ),
            "{result:?}"
        );
        assert!(matches!(
            store.get_message(&message.id),
            Err(StorageError::NotFound)
        ));
        assert!(store.has_processed_transport_id(&transport_id).unwrap());
    }

    fn indexed_id(prefix: u8, index: i64) -> cgka_traits::MessageId {
        let mut bytes = vec![prefix; 32];
        bytes[24..].copy_from_slice(&index.to_be_bytes());
        cgka_traits::MessageId::new(bytes)
    }

    /// `update_message_state` reads a row inside its write transaction. A
    /// legacy row is rewritten whole from that read, so one read before
    /// another connection deleted the row would write it back.
    #[test]
    fn update_message_state_does_not_resurrect_a_row_deleted_while_it_waits() {
        use crate::protocol::storage::write_contention::{Release, SharedDatabase};

        let db = SharedDatabase::new();
        let store = db.open();
        let message = sample_message(mid(1), gid(1), 0);
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        store
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO cgka_messages (id, group_id, epoch, state, record)
                 VALUES (?1, ?2, 0, 1, ?3)",
                params![
                    message.id.as_slice(),
                    message.group_id.as_slice(),
                    serialize(&message).unwrap()
                ],
            )
            .unwrap();

        let id = message.id.clone();
        let blocker = db.hold_write_lock(Release::WhenTheStoreWaits, move |other| {
            other.delete_message(&id).unwrap()
        });
        let result = store.update_message_state(&message.id, MessageState::Processed);
        blocker.join();

        assert!(matches!(result, Err(StorageError::NotFound)), "{result:?}");
        assert!(matches!(
            store.get_message(&message.id),
            Err(StorageError::NotFound)
        ));
    }

    #[test]
    fn update_message_state_runs_inside_outer_engine_transaction() {
        // #424 regression: when the convergence-apply path runs the disposition
        // writes inside an engine `with_transaction`, `update_message_state`
        // must reuse the open transaction instead of opening a nested one
        // ("cannot start a transaction within a transaction"). A torn
        // convergence apply must not leave a message state half-committed:
        // when the outer transaction aborts, the state change rolls back too.
        use cgka_traits::storage::StorageProvider;

        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        let message = sample_message(mid(1), gid(1), 0);
        store.put_message(&message).unwrap();

        let result: Result<(), StorageError> = store.with_transaction(|storage| {
            storage.update_message_state(&message.id, MessageState::Processed)?;
            Err(StorageError::Backend("force rollback".to_string()))
        });
        assert!(
            matches!(&result, Err(StorageError::Backend(message)) if message == "force rollback"),
            "{result:?}"
        );
        assert_eq!(
            store.get_message(&message.id).unwrap().state,
            MessageState::Created,
            "message state must roll back with the aborted outer transaction",
        );

        let result: Result<(), StorageError> = store.with_transaction(|storage| {
            storage.update_message_state(&message.id, MessageState::Processed)?;
            Ok(())
        });
        assert!(result.is_ok(), "nested update must succeed: {result:?}");
        assert_eq!(
            store.get_message(&message.id).unwrap().state,
            MessageState::Processed
        );
    }

    #[test]
    fn pending_authority_is_control_only_and_pruned_with_source_bytes() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        for (index, kind) in [9, 7, 1009, 5, 1984, 1985, 4891].into_iter().enumerate() {
            let message = sample_message(mid(index as u8 + 1), gid(1), 0);
            store.put_message(&message).unwrap();
            let mut event = application_event(message.id);
            if let GroupEvent::MessageReceived { payload, .. } = &mut event {
                *payload =
                    cgka_traits::MarmotAppEvent::new("07".repeat(32), 1, kind, vec![], "payload")
                        .encode()
                        .unwrap();
            }
            store.put_pending_application_event(&event).unwrap();
        }
        let pending = || {
            store
                .pending_application_authority_batch(None, 100)
                .unwrap()
        };
        let requests = pending();
        assert_eq!(requests.len(), 2);
        let ids = requests
            .iter()
            .map(|r| r.message_id.clone())
            .collect::<Vec<_>>();
        assert_eq!(ids, vec![mid(6), mid(7)]);
        // Acknowledging the app output must not discard unresolved evidence.
        store.delete_pending_application_events(&ids).unwrap();
        assert_eq!(pending().len(), 2);
        let result: StorageResult<()> = store.with_transaction(|storage| {
            storage.delete_message(&ids[0])?;
            Err(StorageError::Backend("rollback source pruning".into()))
        });
        assert!(
            matches!(&result, Err(StorageError::Backend(message)) if message == "rollback source pruning"),
            "{result:?}"
        );
        assert_eq!(pending().len(), 2);
        for id in &ids {
            store.delete_message(id).unwrap();
        }
        assert!(pending().is_empty());
    }

    #[test]
    fn named_snapshot_fingerprint_tracks_replacement_not_live_message_traffic() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let mut group = sample_group(gid(1), 0, 0);
        store.put_group(&group).unwrap();
        let fingerprint = || {
            store
                .group_snapshot_fingerprint(&group.id, "source")
                .unwrap()
        };
        let capture = || {
            store
                .create_group_state_snapshot(&group.id, "source")
                .unwrap()
        };
        assert_eq!(fingerprint(), None);
        capture();
        let before = fingerprint();
        assert!(before.is_some());
        store
            .put_message(&sample_message(mid(1), gid(1), 0))
            .unwrap();
        assert_eq!(before, fingerprint());
        group.name = "new policy".into();
        store.put_group(&group).unwrap();
        capture();
        assert_ne!(before, fingerprint());
        store.release_group_snapshot(&group.id, "source").unwrap();
        assert_eq!(fingerprint(), None);
    }

    #[test]
    fn pending_application_event_commits_and_rolls_back_with_message_state() {
        use cgka_traits::storage::StorageProvider;

        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        let committed = sample_message(mid(1), gid(1), 0);
        let rolled_back = sample_message(mid(2), gid(1), 0);
        store.put_message(&committed).unwrap();
        store.put_message(&rolled_back).unwrap();

        store
            .with_transaction(|storage| {
                storage.update_message_state(&committed.id, MessageState::Processed)?;
                storage.put_pending_application_event(&application_event(committed.id.clone()))?;
                Ok::<_, StorageError>(())
            })
            .unwrap();
        assert_eq!(
            store.list_pending_application_events().unwrap(),
            vec![application_event(committed.id.clone())]
        );
        let mut conflicting = application_event(committed.id.clone());
        if let GroupEvent::MessageReceived { payload, .. } = &mut conflicting {
            *payload = b"conflicting authenticated chat".to_vec();
        }
        assert!(matches!(
            store.put_pending_application_event(&conflicting),
            Err(StorageError::Backend(_))
        ));
        assert_eq!(
            store.list_pending_application_events().unwrap(),
            vec![application_event(committed.id.clone())],
            "a conflicting duplicate must not overwrite durable delivery evidence",
        );

        let result: Result<(), StorageError> = store.with_transaction(|storage| {
            storage.update_message_state(&rolled_back.id, MessageState::Processed)?;
            storage.put_pending_application_event(&application_event(rolled_back.id.clone()))?;
            Err(StorageError::Backend("force rollback".to_owned()))
        });
        assert!(
            matches!(&result, Err(StorageError::Backend(message)) if message == "force rollback"),
            "{result:?}"
        );
        assert_eq!(
            store.get_message(&rolled_back.id).unwrap().state,
            MessageState::Created
        );
        assert_eq!(
            store.list_pending_application_events().unwrap(),
            vec![application_event(committed.id.clone())]
        );

        store
            .delete_pending_application_events(&[committed.id])
            .unwrap();
        assert!(store.list_pending_application_events().unwrap().is_empty());
    }

    /// An event stored before its source authority resolved takes that
    /// authority (and a retention it lacked) in place; any other rewrite of
    /// the stored event is refused, and an event needs its message row.
    #[test]
    fn a_pending_event_takes_a_late_authority_in_place_and_refuses_other_rewrites() {
        use cgka_traits::app_event::{AppMessageAuthority, AppMessageRetentionDecision};

        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        let message = sample_message(mid(1), gid(1), 0);
        store.put_message(&message).unwrap();
        let unresolved = application_event(message.id.clone());
        store.put_pending_application_event(&unresolved).unwrap();

        let with = |authority: [u8; 32], payload: &[u8]| {
            let mut event = unresolved.clone();
            if let GroupEvent::MessageReceived {
                authority: slot,
                retention,
                payload: body,
                ..
            } = &mut event
            {
                *slot = Some(AppMessageAuthority {
                    source_context: authority,
                    moderation_grant: false,
                });
                *retention = Some(AppMessageRetentionDecision::new(10, 60));
                *body = payload.to_vec();
            }
            event
        };
        let refused = |rewrite: &GroupEvent| {
            let result = store.put_pending_application_event(rewrite);
            assert!(
                matches!(&result, Err(StorageError::Backend(message))
                    if message == "pending application event id reused with different content"),
                "{result:?}"
            );
        };
        refused(&with([1; 32], b"other chat"));
        let resolved = with([1; 32], b"authenticated chat");
        store.put_pending_application_event(&resolved).unwrap();
        store.put_pending_application_event(&resolved).unwrap();
        assert_eq!(
            store.list_pending_application_events().unwrap(),
            vec![resolved.clone()]
        );

        refused(&with([2; 32], b"authenticated chat"));
        refused(&unresolved);
        assert_eq!(
            store.list_pending_application_events().unwrap(),
            vec![resolved]
        );

        assert!(matches!(
            store.put_pending_application_event(&application_event(mid(2))),
            Err(StorageError::NotFound)
        ));
    }

    #[test]
    fn state_filtered_queries_match_the_full_listing() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        store.put_group(&sample_group(gid(2), 0, 0)).unwrap();

        let with_state = |id, group, epoch, state| {
            let mut message = sample_message(id, group, epoch);
            message.state = state;
            store.put_message(&message).unwrap();
        };
        with_state(mid(1), gid(1), 0, MessageState::Created);
        with_state(mid(2), gid(1), 5, MessageState::PeelDeferred);
        with_state(mid(3), gid(1), 2, MessageState::Retryable);
        with_state(mid(4), gid(1), 7, MessageState::Processed);
        with_state(mid(5), gid(2), 0, MessageState::PeelDeferred);

        let ids = |states: &[MessageState], epoch: u64| {
            store
                .list_messages_in_states(&gid(1), states, EpochId(epoch))
                .unwrap()
                .into_iter()
                .map(|m| m.id)
                .collect::<Vec<_>>()
        };

        assert_eq!(ids(&[MessageState::PeelDeferred], 0), vec![mid(2)]);
        assert_eq!(
            ids(&[MessageState::Created, MessageState::Retryable], 0),
            vec![mid(1), mid(3)],
            "insert order must be preserved",
        );
        assert_eq!(
            ids(&[MessageState::Created, MessageState::Retryable], 1),
            vec![mid(3)],
            "epoch floor must apply",
        );
        assert_eq!(ids(&[], 0), Vec::<cgka_traits::MessageId>::new());

        assert!(
            store
                .has_messages_in_states(&gid(1), &[MessageState::PeelDeferred], EpochId(0))
                .unwrap()
        );
        assert!(
            !store
                .has_messages_in_states(&gid(1), &[MessageState::PeelDeferred], EpochId(6))
                .unwrap(),
            "epoch floor must apply to the existence probe",
        );
        assert!(
            !store
                .has_messages_in_states(&gid(1), &[MessageState::Failed], EpochId(0))
                .unwrap()
        );
        assert!(
            !store
                .has_messages_in_states(&gid(1), &[], EpochId(0))
                .unwrap()
        );

        // Parity with the trait's default (list + filter) semantics.
        for states in [
            &[MessageState::PeelDeferred][..],
            &[MessageState::Created, MessageState::Retryable][..],
            &[MessageState::Processed][..],
        ] {
            let expected: Vec<_> = store
                .list_messages(&gid(1), EpochId(0))
                .unwrap()
                .into_iter()
                .filter(|record| states.contains(&record.state))
                .collect();
            assert_eq!(
                store
                    .list_messages_in_states(&gid(1), states, EpochId(0))
                    .unwrap(),
                expected
            );
            assert_eq!(
                store
                    .has_messages_in_states(&gid(1), states, EpochId(0))
                    .unwrap(),
                !expected.is_empty()
            );
        }
    }

    /// A large batch must return each stored message once in one query,
    /// even with duplicates and missing IDs.
    #[test]
    fn batched_messages_use_one_query_and_omit_missing_ids() {
        use rusqlite::trace::{TraceEvent, TraceEventCodes};
        use std::sync::atomic::{AtomicUsize, Ordering};
        static SELECTS: AtomicUsize = AtomicUsize::new(0);
        fn count(event: TraceEvent<'_>) {
            if let TraceEvent::Stmt(statement, _) = event
                && statement.sql().contains("FROM cgka_messages WHERE id IN")
            {
                SELECTS.fetch_add(1, Ordering::Relaxed);
            }
        }
        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        let mut ids = (0..1002u16)
            .map(|id| MessageId::new(id.to_be_bytes().to_vec()))
            .collect::<Vec<_>>();
        let expected = [0, 499, 500, 999, 1000, 1001]
            .into_iter()
            .map(|at| {
                let record = sample_message(ids[at].clone(), gid(1), 0);
                store.put_message(&record).unwrap();
                (record.id.clone(), record)
            })
            .collect::<std::collections::HashMap<_, _>>();
        ids.push(ids[0].clone());
        store
            .trace_queries_for_test(TraceEventCodes::SQLITE_TRACE_STMT, Some(count))
            .unwrap();
        SELECTS.store(0, Ordering::Relaxed);
        let actual = store.get_messages(&ids).unwrap();
        assert_eq!(SELECTS.load(Ordering::Relaxed), 1);
        assert_eq!(actual, expected);
        // Rebinding the cached statement must drop the previous batch.
        let subset = store.get_messages(&ids[..2]).unwrap();
        assert_eq!(subset.len(), 1);
        assert_eq!(subset[&ids[0]], expected[&ids[0]]);
        assert_eq!(SELECTS.load(Ordering::Relaxed), 2);
        assert!(store.get_messages(&[]).unwrap().is_empty());
        assert_eq!(
            SELECTS.load(Ordering::Relaxed),
            2,
            "empty batches issue no query"
        );
        store
            .trace_queries_for_test(TraceEventCodes::empty(), None)
            .unwrap();
    }

    #[test]
    fn list_messages_filters_by_group_epoch_and_insert_order() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        store.put_group(&sample_group(gid(2), 0, 0)).unwrap();
        store
            .put_message(&sample_message(mid(3), gid(1), 0))
            .unwrap();
        store
            .put_message(&sample_message(mid(1), gid(1), 5))
            .unwrap();
        store
            .put_message(&sample_message(mid(2), gid(2), 9))
            .unwrap();

        let ids: Vec<_> = store
            .list_messages(&gid(1), EpochId(0))
            .unwrap()
            .into_iter()
            .map(|m| m.id)
            .collect();
        assert_eq!(ids, vec![mid(3), mid(1)]);

        let ids: Vec<_> = store
            .list_messages(&gid(1), EpochId(3))
            .unwrap()
            .into_iter()
            .map(|m| m.id)
            .collect();
        assert_eq!(ids, vec![mid(1)]);
    }

    #[test]
    fn deferred_metadata_page_paginates_and_tracks_overwrite_generation() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();

        let make_deferred = |n: u8| MessageRecord {
            id: mid(n),
            group_id: gid(1),
            epoch: EpochId(0),
            state: MessageState::PeelDeferred,
            payload: vec![n; 64],
            deferred_peel: Some(DeferredPeelLifecycle {
                clock_instance_id: 7,
                first_observed_wall_ms: 1_000,
                residence_deadline_wall_ms: 11_000,
                residence_deadline_monotonic_ms: 10_000 + u64::from(n),
                wall_high_water_ms: 1_000,
                distinct_context_attempts: 0,
                live_context_attempts: 0,
                last_context_fingerprint: None,
                last_live_context_fingerprint: None,
            }),
        };

        // Interleave a Processed row to verify state filtering.
        store.put_message(&make_deferred(1)).unwrap();
        store
            .put_message(&sample_message(mid(99), gid(1), 0))
            .unwrap();
        store.put_message(&make_deferred(2)).unwrap();
        store.put_message(&make_deferred(3)).unwrap();

        let page1 = store
            .list_deferred_message_metadata_page(&gid(1), None, 2)
            .unwrap();
        assert_eq!(page1.len(), 2);
        assert_eq!(page1[0].1.id, mid(1));
        assert_eq!(page1[1].1.id, mid(2));
        assert!(page1[1].0 > page1[0].0);

        let gen_before_append = store.deferred_peel_metadata_generation().unwrap().unwrap();
        // Appending a brand-new deferred row does NOT bump overwrite_gen.
        store.put_message(&make_deferred(4)).unwrap();
        assert_eq!(
            store.deferred_peel_metadata_generation().unwrap().unwrap(),
            gen_before_append
        );

        let page2 = store
            .list_deferred_message_metadata_page(&gid(1), Some(page1[1].0), 10)
            .unwrap();
        assert_eq!(page2.len(), 2);
        assert_eq!(page2[0].1.id, mid(3));
        assert_eq!(page2[1].1.id, mid(4));

        // Overwriting an earlier deferred row in place bumps overwrite_gen so
        // any active cursor resets to the beginning.
        store.put_message(&make_deferred(1)).unwrap();
        assert_ne!(
            store.deferred_peel_metadata_generation().unwrap().unwrap(),
            gen_before_append
        );

        // Unrelated app-table writes on a sibling connection (e.g. `marmot-app`
        // committing app rows) bump raw `PRAGMA data_version` without bumping
        // `openmls_data_version()`, so they must NOT invalidate the cursor.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sibling-app-write.db");
        let key = crate::SqlCipherKey::raw([0x77; 32]);
        let primary = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        let sibling = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        primary.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        primary.put_message(&make_deferred(1)).unwrap();
        let gen_before_sibling_app = primary
            .deferred_peel_metadata_generation()
            .unwrap()
            .unwrap();
        sibling
            .lock()
            .unwrap()
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS app_unrelated_scratch (k INTEGER PRIMARY KEY, v TEXT);
                 INSERT INTO app_unrelated_scratch (k, v) VALUES (1, 'tick');",
            )
            .unwrap();
        assert_eq!(
            primary
                .deferred_peel_metadata_generation()
                .unwrap()
                .unwrap(),
            gen_before_sibling_app,
            "sibling connection app-table commit must not invalidate deferred-peel cursor"
        );
        // Conversely, overwriting an existing deferred row on a sibling
        // connection MUST change the primary connection's generation token so
        // an active cursor resets instead of skipping the overwritten row.
        sibling.put_message(&make_deferred(1)).unwrap();
        assert_ne!(
            primary
                .deferred_peel_metadata_generation()
                .unwrap()
                .unwrap(),
            gen_before_sibling_app,
            "sibling connection deferred-row overwrite must invalidate deferred-peel cursor"
        );
    }

    #[test]
    fn update_deferred_peel_lifecycle_guards_state_group_and_legacy_format() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        store.put_group(&sample_group(gid(2), 0, 0)).unwrap();

        let initial = DeferredPeelLifecycle {
            clock_instance_id: 1,
            first_observed_wall_ms: 100,
            residence_deadline_wall_ms: 5_100,
            residence_deadline_monotonic_ms: 5_000,
            wall_high_water_ms: 100,
            distinct_context_attempts: 0,
            live_context_attempts: 0,
            last_context_fingerprint: None,
            last_live_context_fingerprint: None,
        };
        let mut record = MessageRecord {
            id: mid(10),
            group_id: gid(1),
            epoch: EpochId(3),
            state: MessageState::PeelDeferred,
            payload: vec![0xAB; 256],
            deferred_peel: Some(initial.clone()),
        };
        store.put_message(&record).unwrap();

        let mut updated = initial.clone();
        updated.distinct_context_attempts = 1;
        updated.last_context_fingerprint = Some([0x55; 32]);

        // Wrong group, missing id, wrong epoch, wrong payload, or stale
        // expected_previous must return false.
        assert!(
            !store
                .update_deferred_peel_lifecycle(
                    &mid(10),
                    &gid(2),
                    EpochId(3),
                    Some(record.payload.as_slice()),
                    Some(&initial),
                    &updated,
                )
                .unwrap()
        );
        assert!(
            !store
                .update_deferred_peel_lifecycle(
                    &mid(99),
                    &gid(1),
                    EpochId(3),
                    Some(record.payload.as_slice()),
                    Some(&initial),
                    &updated,
                )
                .unwrap()
        );
        assert!(
            !store
                .update_deferred_peel_lifecycle(
                    &mid(10),
                    &gid(1),
                    EpochId(4),
                    Some(record.payload.as_slice()),
                    Some(&initial),
                    &updated,
                )
                .unwrap()
        );
        assert!(
            !store
                .update_deferred_peel_lifecycle(
                    &mid(10),
                    &gid(1),
                    EpochId(3),
                    Some(&[0xCD; 256]),
                    Some(&initial),
                    &updated,
                )
                .unwrap(),
            "in-place payload replacement with same lifecycle must fail CAS"
        );
        assert!(
            !store
                .update_deferred_peel_lifecycle(
                    &mid(10),
                    &gid(1),
                    EpochId(3),
                    Some(record.payload.as_slice()),
                    None,
                    &updated,
                )
                .unwrap()
        );

        // Matching normalized PeelDeferred row updates lifecycle only.
        assert!(
            store
                .update_deferred_peel_lifecycle(
                    &mid(10),
                    &gid(1),
                    EpochId(3),
                    Some(record.payload.as_slice()),
                    Some(&initial),
                    &updated,
                )
                .unwrap()
        );
        let reloaded = store.get_message(&mid(10)).unwrap();
        assert_eq!(reloaded.payload, record.payload);
        assert_eq!(reloaded.epoch, record.epoch);
        assert_eq!(reloaded.deferred_peel, Some(updated.clone()));

        // A stale CAS attempt (passing `initial` after the row moved to
        // `updated`, simulating a concurrent overwrite) must fail without
        // clobbering the newer lifecycle.
        let mut stale_write = initial.clone();
        stale_write.distinct_context_attempts = 9;
        assert!(
            !store
                .update_deferred_peel_lifecycle(
                    &mid(10),
                    &gid(1),
                    EpochId(3),
                    Some(record.payload.as_slice()),
                    Some(&initial),
                    &stale_write,
                )
                .unwrap()
        );
        assert_eq!(
            store.get_message(&mid(10)).unwrap().deferred_peel,
            Some(updated.clone())
        );

        // Non-PeelDeferred row returns false.
        store
            .update_message_state(&mid(10), MessageState::Processed)
            .unwrap();
        assert!(
            !store
                .update_deferred_peel_lifecycle(
                    &mid(10),
                    &gid(1),
                    EpochId(3),
                    Some(record.payload.as_slice()),
                    Some(&updated),
                    &updated,
                )
                .unwrap()
        );

        // Legacy storage_format = 1 row rejects a stale CAS and promotes
        // cleanly when `expected_previous` matches.
        record.id = mid(11);
        let serialized = crate::base::codec::serialize(&record).unwrap();
        store
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO cgka_messages (id, group_id, epoch, state, storage_format, record)
                 VALUES (?1, ?2, ?3, ?4, 1, ?5)",
                params![
                    record.id.as_slice(),
                    record.group_id.as_slice(),
                    3i64,
                    crate::message_state_to_i64(MessageState::PeelDeferred),
                    serialized,
                ],
            )
            .unwrap();
        assert!(
            !store
                .update_deferred_peel_lifecycle(
                    &mid(11),
                    &gid(1),
                    EpochId(3),
                    None,
                    None,
                    &updated,
                )
                .unwrap()
        );
        assert!(
            store
                .update_deferred_peel_lifecycle(
                    &mid(11),
                    &gid(1),
                    EpochId(3),
                    Some(record.payload.as_slice()),
                    Some(&initial),
                    &updated,
                )
                .unwrap()
        );
        assert_eq!(
            store.get_message(&mid(11)).unwrap().deferred_peel,
            Some(updated.clone())
        );

        // Historical format-2 row whose stored JSON omits defaulted fields
        // added later (pre-#1957 `live_context_attempts` /
        // `last_live_context_fingerprint`) must still match decoded
        // `expected_previous` and update cleanly.
        record.id = mid(12);
        store.put_message(&record).unwrap();
        let pre_1957_json = br#"{"clock_instance_id":1,"first_observed_wall_ms":100,"residence_deadline_wall_ms":5100,"residence_deadline_monotonic_ms":5000,"wall_high_water_ms":100,"distinct_context_attempts":0,"last_context_fingerprint":null}"#;
        store
            .lock()
            .unwrap()
            .execute(
                "UPDATE cgka_messages SET deferred_peel = ?1 WHERE id = ?2",
                params![pre_1957_json.as_slice(), mid(12).as_slice()],
            )
            .unwrap();
        assert!(
            store
                .update_deferred_peel_lifecycle(
                    &mid(12),
                    &gid(1),
                    EpochId(3),
                    None,
                    Some(&initial),
                    &updated,
                )
                .unwrap(),
            "historical format-2 JSON missing defaulted fields must update via decoded CAS fallback"
        );
        assert_eq!(
            store.get_message(&mid(12)).unwrap().deferred_peel,
            Some(updated)
        );
    }

    #[test]
    fn delete_deferred_peel_message_if_matches_guards_state_group_epoch_payload_and_legacy_format()
    {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        store.put_group(&sample_group(gid(2), 0, 0)).unwrap();

        let initial = DeferredPeelLifecycle {
            clock_instance_id: 1,
            first_observed_wall_ms: 100,
            residence_deadline_wall_ms: 5_100,
            residence_deadline_monotonic_ms: 5_000,
            wall_high_water_ms: 100,
            distinct_context_attempts: 0,
            live_context_attempts: 0,
            last_context_fingerprint: None,
            last_live_context_fingerprint: None,
        };
        let mut stale = initial.clone();
        stale.distinct_context_attempts = 1;

        let mut record = MessageRecord {
            id: mid(20),
            group_id: gid(1),
            epoch: EpochId(3),
            state: MessageState::PeelDeferred,
            payload: vec![0xAB; 256],
            deferred_peel: Some(initial.clone()),
        };
        store.put_message(&record).unwrap();

        // Wrong group, missing id, wrong epoch, wrong payload, or mismatched
        // lifecycle must return false without deleting the row.
        assert!(
            !store
                .delete_deferred_peel_message_if_matches(
                    &mid(20),
                    &gid(2),
                    EpochId(3),
                    record.payload.as_slice(),
                    Some(&initial),
                )
                .unwrap()
        );
        assert!(
            !store
                .delete_deferred_peel_message_if_matches(
                    &mid(99),
                    &gid(1),
                    EpochId(3),
                    record.payload.as_slice(),
                    Some(&initial),
                )
                .unwrap()
        );
        assert!(
            !store
                .delete_deferred_peel_message_if_matches(
                    &mid(20),
                    &gid(1),
                    EpochId(4),
                    record.payload.as_slice(),
                    Some(&initial),
                )
                .unwrap()
        );
        assert!(
            !store
                .delete_deferred_peel_message_if_matches(
                    &mid(20),
                    &gid(1),
                    EpochId(3),
                    &[0xCD; 256],
                    Some(&initial),
                )
                .unwrap(),
            "in-place payload replacement must fail conditional delete"
        );
        assert!(
            !store
                .delete_deferred_peel_message_if_matches(
                    &mid(20),
                    &gid(1),
                    EpochId(3),
                    record.payload.as_slice(),
                    Some(&stale),
                )
                .unwrap()
        );
        assert!(
            !store
                .delete_deferred_peel_message_if_matches(
                    &mid(20),
                    &gid(1),
                    EpochId(3),
                    record.payload.as_slice(),
                    None,
                )
                .unwrap()
        );
        assert!(store.get_message(&mid(20)).is_ok());

        // Matching format-2 row deletes cleanly without spuriously invalidating
        // the active sweep's forward metadata cursor.
        let gen_before = store.deferred_peel_metadata_generation().unwrap().unwrap();
        assert!(
            store
                .delete_deferred_peel_message_if_matches(
                    &mid(20),
                    &gid(1),
                    EpochId(3),
                    record.payload.as_slice(),
                    Some(&initial),
                )
                .unwrap()
        );
        assert!(matches!(
            store.get_message(&mid(20)),
            Err(StorageError::NotFound)
        ));
        assert_eq!(
            store.deferred_peel_metadata_generation().unwrap().unwrap(),
            gen_before
        );

        // Non-PeelDeferred row must never be deleted.
        record.id = mid(21);
        record.state = MessageState::Processed;
        store.put_message(&record).unwrap();
        assert!(
            !store
                .delete_deferred_peel_message_if_matches(
                    &mid(21),
                    &gid(1),
                    EpochId(3),
                    record.payload.as_slice(),
                    Some(&initial),
                )
                .unwrap()
        );
        assert!(store.get_message(&mid(21)).is_ok());

        // Legacy storage_format = 1 row rejects mismatched epoch/payload/lifecycle
        // and deletes cleanly when all guards match.
        record.id = mid(22);
        record.state = MessageState::PeelDeferred;
        let serialized = crate::base::codec::serialize(&record).unwrap();
        store
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO cgka_messages (id, group_id, epoch, state, storage_format, record)
                 VALUES (?1, ?2, ?3, ?4, 1, ?5)",
                params![
                    record.id.as_slice(),
                    record.group_id.as_slice(),
                    3i64,
                    crate::message_state_to_i64(MessageState::PeelDeferred),
                    serialized,
                ],
            )
            .unwrap();
        assert!(
            !store
                .delete_deferred_peel_message_if_matches(
                    &mid(22),
                    &gid(1),
                    EpochId(3),
                    &[0xCD; 256],
                    Some(&initial),
                )
                .unwrap()
        );
        assert!(
            !store
                .delete_deferred_peel_message_if_matches(
                    &mid(22),
                    &gid(1),
                    EpochId(3),
                    record.payload.as_slice(),
                    Some(&stale),
                )
                .unwrap()
        );
        assert!(
            store
                .delete_deferred_peel_message_if_matches(
                    &mid(22),
                    &gid(1),
                    EpochId(3),
                    record.payload.as_slice(),
                    Some(&initial),
                )
                .unwrap()
        );
        assert!(matches!(
            store.get_message(&mid(22)),
            Err(StorageError::NotFound)
        ));

        // Historical format-2 row whose stored JSON omits defaulted fields
        // added later (pre-#1957) must delete via decoded CAS fallback.
        record.id = mid(23);
        store.put_message(&record).unwrap();
        let pre_1957_json = br#"{"clock_instance_id":1,"first_observed_wall_ms":100,"residence_deadline_wall_ms":5100,"residence_deadline_monotonic_ms":5000,"wall_high_water_ms":100,"distinct_context_attempts":0,"last_context_fingerprint":null}"#;
        store
            .lock()
            .unwrap()
            .execute(
                "UPDATE cgka_messages SET deferred_peel = ?1 WHERE id = ?2",
                params![pre_1957_json.as_slice(), mid(23).as_slice()],
            )
            .unwrap();
        assert!(
            store
                .delete_deferred_peel_message_if_matches(
                    &mid(23),
                    &gid(1),
                    EpochId(3),
                    record.payload.as_slice(),
                    Some(&initial),
                )
                .unwrap(),
            "historical format-2 JSON missing defaulted fields must delete via decoded CAS fallback"
        );
        assert!(matches!(
            store.get_message(&mid(23)),
            Err(StorageError::NotFound)
        ));
    }

    #[test]
    fn deferred_message_metadata_page_is_bounded_independent_of_backlog_size() {
        use rusqlite::StatementStatus;

        let measure = |backlog_rows: usize| -> (Vec<String>, i32, i32, i32, i32) {
            let store = SqliteAccountStorage::in_memory().unwrap();
            store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
            for i in 0..backlog_rows {
                let mut id = [0u8; 32];
                id[..8].copy_from_slice(&(i as u64 + 1).to_be_bytes());
                let mut msg = sample_message(MessageId::new(id.to_vec()), gid(1), (i / 32) as u64);
                msg.state = MessageState::PeelDeferred;
                store.put_message(&msg).unwrap();
            }
            let conn = store.lock().unwrap();
            let explain_sql = format!(
                "EXPLAIN QUERY PLAN {}",
                super::DEFERRED_MESSAGE_METADATA_NEXT_EPOCH_SQL
            );
            let mut explain_stmt = conn.prepare(&explain_sql).unwrap();
            let plan: Vec<String> = explain_stmt
                .query_map(
                    params![
                        gid(1).as_slice(),
                        crate::message_state_to_i64(MessageState::PeelDeferred),
                        -1i64,
                        65i64,
                    ],
                    |row| row.get::<_, String>(3),
                )
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();

            let run_page = |after_epoch: i64| -> (usize, i32, i32) {
                let mut stmt = conn
                    .prepare(super::DEFERRED_MESSAGE_METADATA_NEXT_EPOCH_SQL)
                    .unwrap();
                let count = stmt
                    .query_map(
                        params![
                            gid(1).as_slice(),
                            crate::message_state_to_i64(MessageState::PeelDeferred),
                            after_epoch,
                            65i64,
                        ],
                        |row| row.get::<_, i64>(0),
                    )
                    .unwrap()
                    .count();
                (
                    count,
                    stmt.get_status(StatementStatus::VmStep),
                    stmt.get_status(StatementStatus::Sort),
                )
            };

            let (first_count, first_steps, first_sorts) = run_page(-1);
            assert_eq!(first_count, 65);
            let (mid_count, mid_steps, mid_sorts) = run_page(4);
            assert_eq!(mid_count, 65);
            let (end_count, end_steps, end_sorts) = run_page(i64::MAX / 2);
            assert_eq!(end_count, 0);
            (
                plan,
                first_steps,
                mid_steps,
                end_steps,
                first_sorts + mid_sorts + end_sorts,
            )
        };

        let (plan_512, first_512, mid_512, end_512, sorts_512) = measure(512);
        let (plan_1024, first_1024, mid_1024, end_1024, sorts_1024) = measure(1024);

        assert_eq!(sorts_512, 0, "page query must never sort");
        assert_eq!(sorts_1024, 0, "page query must never sort");
        let joined = plan_1024.join(" | ");
        assert!(
            joined.contains("idx_cgka_messages_group_state_epoch"),
            "expected idx_cgka_messages_group_state_epoch seek, got: {joined}"
        );
        assert!(
            !joined.contains("LIST SUBQUERY") && !joined.contains("TEMP B-TREE"),
            "page query must not materialize backlog or temp B-tree: {joined}"
        );
        assert_eq!(plan_512, plan_1024);
        assert!(
            (first_1024 - first_512).abs() <= 64,
            "first-page VM steps scaled with backlog: 512={first_512}, 1024={first_1024}"
        );
        assert!(
            (mid_1024 - mid_512).abs() <= 64,
            "mid-page VM steps scaled with backlog: 512={mid_512}, 1024={mid_1024}"
        );
        assert!(
            (end_1024 - end_512).abs() <= 64,
            "empty end-page VM steps scaled with backlog: 512={end_512}, 1024={end_1024}"
        );

        // Inserting an earlier-epoch deferred row invalidates the metadata
        // generation even AFTER the higher-epoch row has been retired.
        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        let mut high = sample_message(mid(1), gid(1), 5);
        high.state = MessageState::PeelDeferred;
        store.put_message(&high).unwrap();
        // Retire the higher-epoch row before the backdated arrival lands.
        store
            .update_message_state(&mid(1), MessageState::Processed)
            .unwrap();
        let gen_before = store.deferred_peel_metadata_generation().unwrap().unwrap();
        let mut earlier = sample_message(mid(2), gid(1), 3);
        earlier.state = MessageState::PeelDeferred;
        store.put_message(&earlier).unwrap();
        assert_ne!(
            store.deferred_peel_metadata_generation().unwrap().unwrap(),
            gen_before,
            "earlier-epoch deferred arrival must invalidate active cursor generation even after higher-epoch row retired"
        );

        // Full listing (`list_deferred_message_metadata`) preserves documented
        // insertion order across interleaved epochs.
        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        for (id_byte, epoch) in [(1u8, 5u64), (2, 2), (3, 8)] {
            let mut msg = sample_message(mid(id_byte), gid(1), epoch);
            msg.state = MessageState::PeelDeferred;
            store.put_message(&msg).unwrap();
        }
        let full_epochs: Vec<u64> = store
            .list_deferred_message_metadata(&gid(1))
            .unwrap()
            .into_iter()
            .map(|m| m.epoch.0)
            .collect();
        assert_eq!(full_epochs, vec![5, 2, 8]);

        // Same-epoch equality seek (`DEFERRED_MESSAGE_METADATA_SAME_EPOCH_SQL`)
        // stays O(log N + limit) across different depths (0 vs 200 vs 800) in
        // a 1,024-row single-epoch backlog with zero within-epoch prefix scan.
        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        for i in 0..1024usize {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(i as u64 + 1).to_be_bytes());
            let mut msg = sample_message(MessageId::new(id.to_vec()), gid(1), 7);
            msg.state = MessageState::PeelDeferred;
            store.put_message(&msg).unwrap();
        }
        let conn = store.lock().unwrap();
        let same_plan: Vec<String> = conn
            .prepare(&format!(
                "EXPLAIN QUERY PLAN {}",
                super::DEFERRED_MESSAGE_METADATA_SAME_EPOCH_SQL
            ))
            .unwrap()
            .query_map(
                params![
                    gid(1).as_slice(),
                    crate::message_state_to_i64(MessageState::PeelDeferred),
                    7i64,
                    800i64,
                    65i64,
                ],
                |row| row.get::<_, String>(3),
            )
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let same_joined = same_plan.join(" | ");
        assert!(
            same_joined.contains("idx_cgka_messages_group_state_epoch")
                && same_joined.contains("rowid>?"),
            "expected direct (group_id, state, epoch, rowid>?) seek, got: {same_joined}"
        );
        let run_same_epoch = |after_order: i64| -> (usize, i32) {
            let mut stmt = conn
                .prepare(super::DEFERRED_MESSAGE_METADATA_SAME_EPOCH_SQL)
                .unwrap();
            let count = stmt
                .query_map(
                    params![
                        gid(1).as_slice(),
                        crate::message_state_to_i64(MessageState::PeelDeferred),
                        7i64,
                        after_order,
                        65i64,
                    ],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap()
                .count();
            assert_eq!(stmt.get_status(StatementStatus::Sort), 0);
            (count, stmt.get_status(StatementStatus::VmStep))
        };
        let (c0, s0) = run_same_epoch(0);
        let (c200, s200) = run_same_epoch(200);
        let (c800, s800) = run_same_epoch(800);
        assert_eq!((c0, c200, c800), (65, 65, 65));
        assert!(
            (s200 - s0).abs() <= 64 && (s800 - s0).abs() <= 64,
            "same-epoch VM steps scaled with cursor depth: d0={s0}, d200={s200}, d800={s800}"
        );
    }

    #[test]
    fn update_message_state_to_peel_deferred_invalidates_local_and_sibling_cursors() {
        use cgka_traits::storage::{DeferredPeelGeneration, DeferredPeelGenerationStorage};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("update-state-deferred-gen.db");
        let key = crate::SqlCipherKey::raw([0x78; 32]);
        let primary = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        let sibling = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        primary.put_group(&sample_group(gid(1), 0, 0)).unwrap();

        // Older non-deferred rows (format-2 and legacy format-1) inserted
        // strictly before the settled deferred row.
        for (id_byte, epoch) in [(1u8, 2u64), (2, 2), (5, 2)] {
            let mut row = sample_message(mid(id_byte), gid(1), epoch);
            row.state = MessageState::Processed;
            primary.put_message(&row).unwrap();
        }
        let mut legacy_row = sample_message(mid(4), gid(1), 1);
        legacy_row.state = MessageState::Processed;
        let legacy_blob = crate::base::codec::serialize(&legacy_row).unwrap();
        primary
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO cgka_messages (id, group_id, epoch, state, storage_format, record)
                 VALUES (?1, ?2, ?3, ?4, 1, ?5)",
                params![
                    legacy_row.id.as_slice(),
                    legacy_row.group_id.as_slice(),
                    1i64,
                    crate::message_state_to_i64(MessageState::Processed),
                    legacy_blob,
                ],
            )
            .unwrap();

        let mut newer_deferred = sample_message(mid(3), gid(1), 5);
        newer_deferred.state = MessageState::PeelDeferred;
        primary.put_message(&newer_deferred).unwrap();

        // Settle cursor past `mid(3)` (epoch 5) and arm the generation barrier.
        let page = primary
            .list_deferred_message_metadata_page(&gid(1), None, 64)
            .unwrap();
        assert_eq!(page.len(), 1);
        let settled_cursor = page[0].0;
        primary
            .put_deferred_peel_generation(&DeferredPeelGeneration {
                group_id: gid(1),
                context_fingerprint: [0x21; 32],
            })
            .unwrap();

        // 1. Original connection transitions older `mid(1)` into PeelDeferred:
        //    both local and sibling generations must advance and block the
        //    atomic tail check against the previously settled cursor.
        let primary_gen_0 = primary
            .deferred_peel_metadata_generation()
            .unwrap()
            .unwrap();
        let sibling_gen_0 = sibling
            .deferred_peel_metadata_generation()
            .unwrap()
            .unwrap();
        primary
            .update_message_state(&mid(1), MessageState::PeelDeferred)
            .unwrap();
        let primary_gen_1 = primary
            .deferred_peel_metadata_generation()
            .unwrap()
            .unwrap();
        let sibling_gen_1 = sibling
            .deferred_peel_metadata_generation()
            .unwrap()
            .unwrap();
        assert_ne!(
            primary_gen_1, primary_gen_0,
            "local transition into PeelDeferred must invalidate local cursor generation"
        );
        assert_ne!(
            sibling_gen_1, sibling_gen_0,
            "local transition into PeelDeferred must invalidate sibling cursor generation"
        );
        assert!(
            !primary
                .delete_deferred_peel_generation_if_tail_empty(
                    &gid(1),
                    Some(primary_gen_0),
                    Some(settled_cursor),
                )
                .unwrap(),
            "stale primary generation must not clear barrier after older row became PeelDeferred"
        );
        assert!(
            !sibling
                .delete_deferred_peel_generation_if_tail_empty(
                    &gid(1),
                    Some(sibling_gen_0),
                    Some(settled_cursor),
                )
                .unwrap(),
            "stale sibling generation must not clear barrier after older row became PeelDeferred"
        );
        assert!(primary.deferred_peel_generation(&gid(1)).unwrap().is_some());

        // No-op `PeelDeferred -> PeelDeferred` and `NotFound` must not bump.
        primary
            .update_message_state(&mid(1), MessageState::PeelDeferred)
            .unwrap();
        assert!(matches!(
            primary.update_message_state(&mid(99), MessageState::PeelDeferred),
            Err(StorageError::NotFound)
        ));
        assert_eq!(
            primary
                .deferred_peel_metadata_generation()
                .unwrap()
                .unwrap(),
            primary_gen_1
        );
        assert_eq!(
            sibling
                .deferred_peel_metadata_generation()
                .unwrap()
                .unwrap(),
            sibling_gen_1
        );

        // 2. Sibling connection transitions older `mid(2)` into PeelDeferred:
        //    both original and sibling generations must advance and block the
        //    atomic tail check.
        sibling
            .update_message_state(&mid(2), MessageState::PeelDeferred)
            .unwrap();
        let primary_gen_2 = primary
            .deferred_peel_metadata_generation()
            .unwrap()
            .unwrap();
        let sibling_gen_2 = sibling
            .deferred_peel_metadata_generation()
            .unwrap()
            .unwrap();
        assert_ne!(
            primary_gen_2, primary_gen_1,
            "sibling transition into PeelDeferred must invalidate original connection cursor generation"
        );
        assert_ne!(
            sibling_gen_2, sibling_gen_1,
            "sibling transition into PeelDeferred must invalidate sibling's own cursor generation"
        );
        assert!(
            !primary
                .delete_deferred_peel_generation_if_tail_empty(
                    &gid(1),
                    Some(primary_gen_1),
                    Some(settled_cursor),
                )
                .unwrap()
        );
        assert!(
            !sibling
                .delete_deferred_peel_generation_if_tail_empty(
                    &gid(1),
                    Some(sibling_gen_1),
                    Some(settled_cursor),
                )
                .unwrap()
        );

        // 3. Legacy storage_format = 1 row transitioned into PeelDeferred also
        //    invalidates both connections.
        primary
            .update_message_state(&mid(4), MessageState::PeelDeferred)
            .unwrap();
        let primary_gen_3 = primary
            .deferred_peel_metadata_generation()
            .unwrap()
            .unwrap();
        let sibling_gen_3 = sibling
            .deferred_peel_metadata_generation()
            .unwrap()
            .unwrap();
        assert_ne!(primary_gen_3, primary_gen_2);
        assert_ne!(sibling_gen_3, sibling_gen_2);

        // 4. Rolling back a transaction that transitions `mid(5)` into
        //    PeelDeferred must roll back the durable epoch bump too.
        let rollback: StorageResult<()> = primary.with_transaction(|tx| {
            tx.update_message_state(&mid(5), MessageState::PeelDeferred)?;
            Err(StorageError::Backend("abort transition".into()))
        });
        assert!(
            matches!(&rollback, Err(StorageError::Backend(message)) if message == "abort transition"),
            "{rollback:?}"
        );
        assert_eq!(
            primary.get_message(&mid(5)).unwrap().state,
            MessageState::Processed
        );
        assert_eq!(
            sibling
                .deferred_peel_metadata_generation()
                .unwrap()
                .unwrap(),
            sibling_gen_3,
            "rolled-back PeelDeferred transition must not advance sibling generation"
        );

        // 5. Retiring a row out of PeelDeferred must NOT bump either generation.
        let primary_gen_before_retire = primary
            .deferred_peel_metadata_generation()
            .unwrap()
            .unwrap();
        primary
            .update_message_state(&mid(1), MessageState::Processed)
            .unwrap();
        assert_eq!(
            primary
                .deferred_peel_metadata_generation()
                .unwrap()
                .unwrap(),
            primary_gen_before_retire
        );
        assert_eq!(
            sibling
                .deferred_peel_metadata_generation()
                .unwrap()
                .unwrap(),
            sibling_gen_3
        );
    }
}

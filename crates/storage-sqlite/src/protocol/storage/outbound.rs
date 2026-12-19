use crate::base::connection::CachedSql;
use crate::base::connection::retry_on_busy;
use crate::{SqliteAccountStorage, SqliteResultExt, created_at_to_i64, deserialize, serialize};
use cgka_traits::OutboundFanout;
use cgka_traits::storage::{
    ChangeNotDelivered, OutboundFanoutStorage, OutboundIntentStorage, OwnCommitIntent,
    QueuedOutboundIntent, StorageError, StorageResult,
};
use cgka_traits::types::{GroupId, MessageId};
use rusqlite::{OptionalExtension, params};

impl OutboundIntentStorage for SqliteAccountStorage {
    fn put_queued_outbound_intent(&self, record: &QueuedOutboundIntent) -> StorageResult<()> {
        // #484: the queued-outbound path is taken by `Engine::do_send` when
        // convergence is unsettled, so this is a real user message-send write.
        // Accepting the queue and releasing its submitted draft share one transaction.
        let serialized = serialize(record)?;
        let created_at = created_at_to_i64(record.created_at_ms)?;
        let write = || {
            let mut connection = self.lock()?;
            let conn = connection.savepoint().storage()?;
            conn.execute_cached(
                "INSERT INTO cgka_queued_outbound (id, group_id, created_at_ms, record)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(id) DO UPDATE SET
                    group_id = excluded.group_id,
                    created_at_ms = excluded.created_at_ms,
                    record = excluded.record",
                params![
                    record.id.as_slice(),
                    record.group_id.as_slice(),
                    created_at,
                    serialized,
                ],
            )
            .storage()?;
            let changed =
                if let cgka_traits::SendIntent::AppMessage { payload, .. } = &record.intent {
                    crate::cross::outbound::accept_confirmed_payload(
                        &conn,
                        &hex::encode(record.group_id.as_slice()),
                        payload,
                    )
                } else {
                    Ok(false)
                }?;
            conn.commit().storage()?;
            Ok(changed)
        };
        let changed = self.connection.with_transaction(write)?;
        if changed {
            crate::cross::outbound::notify_draft_committed(
                self,
                &hex::encode(record.group_id.as_slice()),
            );
        }
        Ok(())
    }

    fn list_queued_outbound_intents(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Vec<QueuedOutboundIntent>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT record FROM cgka_queued_outbound
                 WHERE group_id = ?1
                 ORDER BY insert_order",
            )
            .storage()?;
        let records = stmt
            .query_map(params![group_id.as_slice()], |row| row.get::<_, Vec<u8>>(0))
            .storage()?
            .collect::<Result<Vec<_>, _>>()
            .storage()?;
        records.iter().map(|record| deserialize(record)).collect()
    }

    fn retire_refused_queued_outbound_intent(
        &self,
        record: &QueuedOutboundIntent,
        error_kind: &str,
    ) -> StorageResult<()> {
        // A message refused for a new member settles its local send in the
        // same transaction, so a crash before the host sees the announcement
        // cannot leave the send looking pending. Any other refusal is the
        // plain delete.
        let cgka_traits::SendIntent::AppMessage { payload, .. } = &record.intent else {
            return self.delete_queued_outbound_intent(&record.id);
        };
        if error_kind != cgka_traits::error::EngineError::AppMessageNewMembers.privacy_safe_kind() {
            return self.delete_queued_outbound_intent(&record.id);
        }
        self.connection.with_transaction(|| {
            self.delete_queued_outbound_intent(&record.id)?;
            let conn = self.lock()?;
            crate::cross::outbound::refuse_queued_payload(
                &conn,
                &hex::encode(record.group_id.as_slice()),
                payload,
            )
        })
    }

    fn delete_queued_outbound_intent(&self, id: &MessageId) -> StorageResult<()> {
        // #484: delete is also on the queued send path (the intent is removed
        // once it is published), and is a single autocommit statement, so the
        // whole statement is safe to retry on transient lock contention.
        let delete = || {
            self.lock()?
                .execute_cached(
                    "DELETE FROM cgka_queued_outbound WHERE id = ?1",
                    params![id.as_slice()],
                )
                .storage()
        };
        let changed = if self.connection.is_current_thread_transaction_owner() {
            delete()?
        } else {
            retry_on_busy(delete)?
        };
        if changed == 0 {
            return Err(StorageError::NotFound);
        }
        Ok(())
    }

    fn put_own_commit_intent(&self, record: &OwnCommitIntent) -> StorageResult<()> {
        // Written inside the send path right after a commit is staged, and
        // read only by supersession reconcilers, so a single autocommit upsert
        // is safe to retry on transient lock contention.
        let serialized = serialize(record)?;
        let write = || {
            let conn = self.lock()?;
            conn.execute_cached(
                "INSERT INTO cgka_own_commit_intents (commit_id, group_id, insert_order, record)
                 VALUES (
                    ?1,
                    ?2,
                    (SELECT COALESCE(MAX(insert_order), 0) + 1 FROM cgka_own_commit_intents),
                    ?3
                 )
                 ON CONFLICT(commit_id) DO UPDATE SET
                    group_id = excluded.group_id,
                    record = excluded.record",
                params![
                    record.commit_id.as_slice(),
                    record.group_id.as_slice(),
                    serialized,
                ],
            )
            .storage()?;
            Ok(())
        };
        if self.connection.is_current_thread_transaction_owner() {
            write()
        } else {
            retry_on_busy(write)
        }
    }

    fn own_commit_intent(&self, commit_id: &MessageId) -> StorageResult<Option<OwnCommitIntent>> {
        let conn = self.lock()?;
        let record = conn
            .query_row_cached(
                "SELECT record FROM cgka_own_commit_intents WHERE commit_id = ?1",
                params![commit_id.as_slice()],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()
            .storage()?;
        record.map(|record| deserialize(&record)).transpose()
    }

    fn list_own_commit_intents(
        &self,
        group_id: Option<&GroupId>,
    ) -> StorageResult<Vec<OwnCommitIntent>> {
        let conn = self.lock()?;
        let records = match group_id {
            Some(group_id) => {
                let mut stmt = conn
                    .prepare_cached(
                        "SELECT record FROM cgka_own_commit_intents
                         WHERE group_id = ?1
                         ORDER BY insert_order",
                    )
                    .storage()?;
                stmt.query_map(params![group_id.as_slice()], |row| row.get::<_, Vec<u8>>(0))
                    .storage()?
                    .collect::<Result<Vec<_>, _>>()
                    .storage()?
            }
            None => {
                let mut stmt = conn
                    .prepare_cached(
                        "SELECT record FROM cgka_own_commit_intents ORDER BY insert_order",
                    )
                    .storage()?;
                stmt.query_map([], |row| row.get::<_, Vec<u8>>(0))
                    .storage()?
                    .collect::<Result<Vec<_>, _>>()
                    .storage()?
            }
        };
        records.iter().map(|record| deserialize(record)).collect()
    }

    fn delete_own_commit_intent(&self, commit_id: &MessageId) -> StorageResult<()> {
        let delete = || {
            self.lock()?
                .execute_cached(
                    "DELETE FROM cgka_own_commit_intents WHERE commit_id = ?1",
                    params![commit_id.as_slice()],
                )
                .storage()
        };
        if self.connection.is_current_thread_transaction_owner() {
            delete()?;
        } else {
            retry_on_busy(delete)?;
        }
        Ok(())
    }

    /// The table is outside every snapshot (migration 0210): a rewind neither
    /// drops nor restores a record, and its rows go with the group's
    /// `cgka_groups` row.
    fn put_change_not_delivered(&self, record: &ChangeNotDelivered) -> StorageResult<()> {
        let serialized = serialize(record)?;
        let write = || {
            self.lock()?
                .execute_cached(
                    "INSERT INTO cgka_changes_not_delivered (commit_id, group_id, record)
                     VALUES (?1, ?2, ?3)
                     ON CONFLICT(commit_id) DO NOTHING",
                    params![
                        record.commit_id.as_slice(),
                        record.group_id.as_slice(),
                        serialized
                    ],
                )
                .storage()
        };
        if self.connection.is_current_thread_transaction_owner() {
            write()?;
        } else {
            retry_on_busy(write)?;
        }
        Ok(())
    }

    fn changes_not_delivered(&self, group_id: &GroupId) -> StorageResult<Vec<ChangeNotDelivered>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT record FROM cgka_changes_not_delivered
                 WHERE group_id = ?1
                 ORDER BY rowid",
            )
            .storage()?;
        let records = stmt
            .query_map(params![group_id.as_slice()], |row| row.get::<_, Vec<u8>>(0))
            .storage()?
            .collect::<Result<Vec<_>, _>>()
            .storage()?;
        records.iter().map(|record| deserialize(record)).collect()
    }

    fn delete_change_not_delivered(
        &self,
        group_id: &GroupId,
        commit_id: &MessageId,
    ) -> StorageResult<bool> {
        let delete = || {
            self.lock()?
                .execute_cached(
                    "DELETE FROM cgka_changes_not_delivered
                     WHERE group_id = ?1 AND commit_id = ?2",
                    params![group_id.as_slice(), commit_id.as_slice()],
                )
                .storage()
        };
        let deleted = if self.connection.is_current_thread_transaction_owner() {
            delete()?
        } else {
            retry_on_busy(delete)?
        };
        Ok(deleted > 0)
    }
}

impl OutboundFanoutStorage for SqliteAccountStorage {
    fn put_outbound_fanout(&self, fanout: &OutboundFanout) -> StorageResult<()> {
        let serialized = serialize(fanout)?;
        let write = || {
            let mut connection = self.lock()?;
            let conn = connection.savepoint().storage()?;
            let previous = conn
                .query_row_cached(
                    "SELECT record FROM cgka_outbound_fanout WHERE message_id = ?1",
                    params![fanout.message_id().as_slice()],
                    |row| row.get::<_, Vec<u8>>(0),
                )
                .optional()
                .storage()?
                .map(|record| deserialize::<OutboundFanout>(&record))
                .transpose()?;
            if let Some(previous) = &previous {
                fanout.validate_successor_of(previous).map_err(|_| {
                    StorageError::Backend(
                        "outbound fanout update would alter or regress durable state".into(),
                    )
                })?;
            }
            if let Some(pending) = fanout.pending_ref() {
                crate::protocol::provider::raise_pending_ref(&conn, pending.as_u64())?;
            }
            conn.execute_cached(
                "INSERT INTO cgka_outbound_fanout (message_id, group_id, record)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(message_id) DO UPDATE SET
                    group_id = excluded.group_id,
                    record = excluded.record",
                params![
                    fanout.message_id().as_slice(),
                    fanout.group_id().map(GroupId::as_slice),
                    serialized,
                ],
            )
            .storage()?;
            conn.execute_cached(
                "DELETE FROM cgka_outbound_fanout_pending_welcomes
                 WHERE outbound_message_id = ?1",
                params![fanout.message_id().as_slice()],
            )
            .storage()?;
            for welcome in fanout.pending_post_confirmation_welcomes() {
                conn.execute_cached(
                    "INSERT OR IGNORE INTO cgka_outbound_fanout_pending_welcomes
                         (outbound_message_id, welcome_id)
                     VALUES (?1, ?2)",
                    params![fanout.message_id().as_slice(), welcome.id.as_slice()],
                )
                .storage()?;
            }
            if let Some(previous) = &previous {
                for welcome in previous.pending_post_confirmation_welcomes() {
                    let still_referenced = fanout
                        .pending_post_confirmation_welcomes()
                        .iter()
                        .any(|kept| kept.id == welcome.id);
                    if !still_referenced {
                        super::maintenance::compact_completed_welcome_fanout_on_connection(
                            &conn,
                            &welcome.id,
                        )?;
                    }
                }
            }
            let changed = if let Some(message) = fanout.application_message() {
                crate::cross::outbound::accept_confirmed_event(
                    &conn,
                    &hex::encode(message.group_id.as_slice()),
                    &message.app_event_id,
                )
            } else {
                Ok(false)
            }?;
            conn.commit().storage()?;
            Ok(changed)
        };
        let changed = self.connection.with_transaction(write)?;
        if changed && let Some(message) = fanout.application_message() {
            crate::cross::outbound::notify_draft_committed(
                self,
                &hex::encode(message.group_id.as_slice()),
            );
        }
        Ok(())
    }

    fn outbound_fanout(&self, message_id: &MessageId) -> StorageResult<Option<OutboundFanout>> {
        let conn = self.lock()?;
        let record = conn
            .query_row_cached(
                "SELECT record FROM cgka_outbound_fanout WHERE message_id = ?1",
                params![message_id.as_slice()],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()
            .storage()?;
        record.map(|record| deserialize(&record)).transpose()
    }

    fn list_outbound_fanouts(&self) -> StorageResult<Vec<OutboundFanout>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT record FROM cgka_outbound_fanout
                 ORDER BY insert_order",
            )
            .storage()?;
        let records = stmt
            .query_map([], |row| row.get::<_, Vec<u8>>(0))
            .storage()?
            .collect::<Result<Vec<_>, _>>()
            .storage()?;
        records.iter().map(|record| deserialize(record)).collect()
    }

    fn outbound_fanouts_for_app_event(
        &self,
        app_event_id: &str,
    ) -> StorageResult<Vec<OutboundFanout>> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare_cached(
            "SELECT record FROM cgka_outbound_fanout
             WHERE lower(json_extract(CAST(record AS TEXT), '$.application_message.app_event_id')) = lower(?1)
             ORDER BY insert_order"
        ).storage()?;
        let records = stmt
            .query_map(params![app_event_id], |row| row.get::<_, Vec<u8>>(0))
            .storage()?
            .collect::<Result<Vec<_>, _>>()
            .storage()?;
        records.iter().map(|record| deserialize(record)).collect()
    }

    fn list_outbound_fanouts_for_group(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Vec<OutboundFanout>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT record FROM cgka_outbound_fanout
                 WHERE group_id = ?1
                 ORDER BY insert_order",
            )
            .storage()?;
        let records = stmt
            .query_map(params![group_id.as_slice()], |row| row.get::<_, Vec<u8>>(0))
            .storage()?
            .collect::<Result<Vec<_>, _>>()
            .storage()?;
        records.iter().map(|record| deserialize(record)).collect()
    }

    fn delete_outbound_fanout(&self, message_id: &MessageId) -> StorageResult<()> {
        let delete = || {
            self.connection.with_transaction(|| {
                let mut connection = self.lock()?;
                let conn = connection.savepoint().storage()?;
                let released_ids: Vec<MessageId> = {
                    let mut stmt = conn
                        .prepare_cached(
                            "SELECT welcome_id FROM cgka_outbound_fanout_pending_welcomes
                             WHERE outbound_message_id = ?1",
                        )
                        .storage()?;
                    stmt.query_map(params![message_id.as_slice()], |row| {
                        row.get::<_, Vec<u8>>(0).map(MessageId::new)
                    })
                    .storage()?
                    .collect::<Result<Vec<_>, _>>()
                    .storage()?
                };
                conn.execute_cached(
                    "DELETE FROM cgka_outbound_fanout WHERE message_id = ?1",
                    params![message_id.as_slice()],
                )
                .storage()?;
                for welcome_id in &released_ids {
                    super::maintenance::compact_completed_welcome_fanout_on_connection(
                        &conn, welcome_id,
                    )?;
                }
                conn.commit().storage()?;
                Ok(())
            })
        };
        if self.connection.is_current_thread_transaction_owner() {
            delete()?;
        } else {
            retry_on_busy(delete)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::SqliteAccountStorage;
    use crate::base::test_support::{gid, mid, sample_group, sample_queued_intent};
    use cgka_traits::engine_state::PendingStateRef;
    use cgka_traits::storage::{GroupStorage, OutboundFanoutStorage, OutboundIntentStorage};
    use cgka_traits::{
        AppMessageRetentionDecision, EpochId, MemberId, OutboundApplicationMessage, OutboundFanout,
        Timestamp, TransportEndpoint, TransportEnvelope, TransportMessage, TransportPublishRequest,
        TransportPublishTarget, TransportSource,
    };

    fn sample_fanout(id: u8) -> OutboundFanout {
        OutboundFanout::stage(
            TransportPublishRequest {
                account_id: MemberId::new(vec![0xA1; 32]),
                message: TransportMessage {
                    id: mid(id),
                    payload: vec![id; 64],
                    timestamp: Timestamp(55),
                    causal_deps: Vec::new(),
                    source: TransportSource("marmot.transport.nostr".into()),
                    envelope: TransportEnvelope::GroupMessage {
                        transport_group_id: vec![0xC3; 32],
                    },
                },
                target: TransportPublishTarget::Group {
                    group_id: gid(1),
                    transport_group_id: vec![0xC3; 32],
                    endpoints: vec![
                        TransportEndpoint("wss://one.example".into()),
                        TransportEndpoint("wss://two.example".into()),
                    ],
                },
                required_acks: 1,
            },
            Some(PendingStateRef::new(41)),
            Some(gid(1)),
            99,
        )
        .unwrap()
    }

    #[test]
    fn pending_artifacts_atomic() {
        use cgka_traits::maintenance::{
            DurableGroupEvolution, GroupEvolutionPhase, GroupEvolutionSemantic, MaintenanceTrigger,
        };
        use cgka_traits::storage::{
            MaintenanceStorage, MessageStorage, StorageError, StorageProvider,
        };

        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        store
            .create_group_snapshot(&gid(1), "before-pending")
            .unwrap();
        for evolution in [false, true] {
            let expected = if evolution {
                u64::MAX
            } else {
                i64::MAX as u64 + 1
            };
            let previous = store.pending_ref_high_water().unwrap();
            let table = if evolution {
                "cgka_group_evolutions"
            } else {
                "cgka_outbound_fanout"
            };
            let fanout = OutboundFanout::stage(
                sample_fanout(17).request().clone(),
                Some(PendingStateRef::new(expected)),
                Some(gid(1)),
                99,
            )
            .unwrap();
            let record = DurableGroupEvolution {
                id: mid(18),
                group_id: gid(1),
                source_epoch: EpochId(0),
                target_epoch: EpochId(1),
                phase: GroupEvolutionPhase::Prepared,
                semantic: GroupEvolutionSemantic::SelfUpdate {
                    trigger: MaintenanceTrigger::Manual,
                    obligation_id: None,
                },
                own_leaf_before_hash: None,
                removal_members: vec![],
                signed_message_id: None,
                pending_ref: Some(PendingStateRef::new(expected)),
            };
            store
                .lock()
                .unwrap()
                .execute_batch(&format!(
                    "CREATE TRIGGER refuse_pending BEFORE INSERT ON {table}
                 BEGIN SELECT RAISE(ABORT, 'pending artifact fault'); END;"
                ))
                .unwrap();
            let write = || {
                if evolution {
                    store.put_group_evolution(&record)
                } else {
                    store.put_outbound_fanout(&fanout)
                }
            };
            // A caller may catch this operation's error and still commit its
            // outer transaction. Neither half of the failed write may escape.
            store.with_transaction(|_| {
                let error = write().unwrap_err();
                assert!(matches!(error, StorageError::Backend(message) if message.contains("pending artifact fault")));
                Ok::<_, StorageError>(())
            }).unwrap();
            assert_eq!(store.pending_ref_high_water().unwrap(), previous);
            assert_eq!(store.outbound_fanout(fanout.message_id()).unwrap(), None);
            assert_eq!(store.group_evolution(&record.id).unwrap(), None);
            store
                .lock()
                .unwrap()
                .execute_batch("DROP TRIGGER refuse_pending")
                .unwrap();
            write().unwrap();
            assert_eq!(store.pending_ref_high_water().unwrap(), expected);
            store.delete_outbound_fanout(fanout.message_id()).unwrap();
            store.delete_group_evolution(&record.id).unwrap();
            store
                .rollback_group_to_snapshot(&gid(1), "before-pending")
                .unwrap();
            assert_eq!(store.pending_ref_high_water().unwrap(), expected);
        }
        store.put_outbound_fanout(&sample_fanout(20)).unwrap();
        assert_eq!(store.pending_ref_high_water().unwrap(), u64::MAX);
    }

    #[test]
    fn pending_metadata_fails_closed() {
        use cgka_traits::storage::{StorageError, StorageProvider};

        for malformed in [true, false] {
            let store = SqliteAccountStorage::in_memory().unwrap();
            store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
            store
                .lock()
                .unwrap()
                .execute_batch(if malformed {
                    "PRAGMA ignore_check_constraints = ON;
                 UPDATE cgka_pending_ref_watermark SET high_water = X'ff';"
                } else {
                    "DELETE FROM cgka_pending_ref_watermark;"
                })
                .unwrap();
            for error in [
                store.pending_ref_high_water().unwrap_err(),
                store.put_outbound_fanout(&sample_fanout(19)).unwrap_err(),
            ] {
                assert!(
                    matches!(error, StorageError::Backend(message) if message == "pending reference high-water metadata is missing or corrupt")
                );
            }
            assert_eq!(store.outbound_fanout(&mid(19)).unwrap(), None);
        }
    }

    /// The SQL predicate must follow the serialized fanout layout and keep
    /// case-insensitive carrier identity without loading unrelated commits.
    #[test]
    fn application_event_fanout_lookup_matches_case_and_ignores_commits() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        for (id, app_event_id) in [
            (1, Some("aAbB")),
            (2, None),
            (3, Some("other")),
            (4, Some("AABB")),
        ] {
            let mut fanout = sample_fanout(id);
            if let Some(app_event_id) = app_event_id {
                fanout
                    .set_application_message(OutboundApplicationMessage {
                        authority: None,
                        group_id: gid(1),
                        app_event_id: app_event_id.into(),
                        source_epoch: EpochId(0),
                        retention: AppMessageRetentionDecision::new(100, 30),
                    })
                    .unwrap();
                let json: serde_json::Value =
                    serde_json::from_slice(&crate::serialize(&fanout).unwrap()).unwrap();
                assert_eq!(json["application_message"]["app_event_id"], app_event_id);
            }
            store.put_outbound_fanout(&fanout).unwrap();
        }
        let found = store.outbound_fanouts_for_app_event("aaBB").unwrap();
        assert_eq!(
            found
                .iter()
                .map(|fanout| fanout.message_id().clone())
                .collect::<Vec<_>>(),
            vec![mid(1), mid(4)]
        );
        assert!(
            store
                .outbound_fanouts_for_app_event("missing")
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            store.outbound_fanouts_for_app_event("other").unwrap()[0].message_id(),
            &mid(3)
        );
    }

    #[test]
    fn frozen_outbound_fanout_round_trips_and_updates_in_place() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        let mut fanout = sample_fanout(7);
        // Successors cannot change the application message, so the equality
        // below also proves it survives the in-place updates.
        fanout
            .set_application_message(OutboundApplicationMessage {
                authority: None,
                group_id: gid(1),
                app_event_id: "durable-app-event".into(),
                source_epoch: EpochId(7),
                retention: AppMessageRetentionDecision::new(100, 30),
            })
            .unwrap();

        store.put_outbound_fanout(&fanout).unwrap();
        fanout.mark_attempt_started(0).unwrap();
        store.put_outbound_fanout(&fanout).unwrap();
        fanout.mark_target_accepted(0).unwrap();
        store.put_outbound_fanout(&fanout).unwrap();

        assert_eq!(
            store.outbound_fanout(&mid(7)).unwrap(),
            Some(fanout.clone())
        );
        assert_eq!(store.list_outbound_fanouts().unwrap(), vec![fanout.clone()]);
        assert_eq!(
            store.list_outbound_fanouts_for_group(&gid(1)).unwrap(),
            vec![fanout]
        );
        assert!(
            store
                .list_outbound_fanouts_for_group(&gid(2))
                .unwrap()
                .is_empty()
        );
        store.delete_outbound_fanout(&mid(7)).unwrap();
        assert!(store.list_outbound_fanouts().unwrap().is_empty());
    }

    #[test]
    fn frozen_outbound_fanout_rejects_route_replacement_and_state_regression() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        let initial = sample_fanout(9);
        store.put_outbound_fanout(&initial).unwrap();

        let mut replacement_request = initial.request().clone();
        replacement_request.target = TransportPublishTarget::Group {
            group_id: gid(1),
            transport_group_id: vec![0xC3; 32],
            endpoints: vec![TransportEndpoint("wss://replacement.example".into())],
        };
        let replacement = OutboundFanout::stage(
            replacement_request,
            Some(PendingStateRef::new(41)),
            Some(gid(1)),
            99,
        )
        .unwrap();
        assert!(store.put_outbound_fanout(&replacement).is_err());
        assert_eq!(
            store.outbound_fanout(&mid(9)).unwrap(),
            Some(initial.clone())
        );

        let mut attempting = initial.clone();
        attempting.mark_attempt_started(0).unwrap();
        store.put_outbound_fanout(&attempting).unwrap();
        let mut accepted = attempting.clone();
        accepted.mark_target_accepted(0).unwrap();
        store.put_outbound_fanout(&accepted).unwrap();

        assert!(store.put_outbound_fanout(&attempting).is_err());
        assert_eq!(store.outbound_fanout(&mid(9)).unwrap(), Some(accepted));
    }

    #[test]
    fn queued_outbound_intents_are_group_scoped_and_ordered() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        store.put_group(&sample_group(gid(2), 0, 0)).unwrap();
        store
            .put_queued_outbound_intent(&sample_queued_intent(mid(3), gid(1)))
            .unwrap();
        store
            .put_queued_outbound_intent(&sample_queued_intent(mid(1), gid(1)))
            .unwrap();
        store
            .put_queued_outbound_intent(&sample_queued_intent(mid(2), gid(2)))
            .unwrap();

        let ids: Vec<_> = store
            .list_queued_outbound_intents(&gid(1))
            .unwrap()
            .into_iter()
            .map(|queued| queued.id)
            .collect();
        assert_eq!(ids, vec![mid(3), mid(1)]);

        store.delete_queued_outbound_intent(&mid(3)).unwrap();
        let ids: Vec<_> = store
            .list_queued_outbound_intents(&gid(1))
            .unwrap()
            .into_iter()
            .map(|queued| queued.id)
            .collect();
        assert_eq!(ids, vec![mid(1)]);
        assert!(matches!(
            store.delete_queued_outbound_intent(&mid(3)),
            Err(cgka_traits::storage::StorageError::NotFound)
        ));
    }

    #[test]
    fn own_commit_intents_round_trip_and_list_in_insert_order() {
        use cgka_traits::storage::{OwnCommitBaseline, OwnCommitIntent};
        use cgka_traits::types::{GroupId, MessageId};
        use cgka_traits::{EpochId, SendIntent};

        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        store.put_group(&sample_group(gid(2), 0, 0)).unwrap();
        let record = |commit_id: MessageId, group_id: GroupId| OwnCommitIntent {
            commit_id,
            group_id: group_id.clone(),
            source_epoch: EpochId(3),
            intent: SendIntent::UpdateGroupData {
                group_id,
                name: Some("renamed".to_owned()),
                description: None,
            },
            baseline: OwnCommitBaseline::GroupProfile {
                name: "before".to_owned(),
                description: "described".to_owned(),
            },
            reinvite: None,
            reissue_attempts: 1,
            created_at_ms: 42,
        };
        store
            .put_own_commit_intent(&record(mid(3), gid(1)))
            .unwrap();
        store
            .put_own_commit_intent(&record(mid(1), gid(1)))
            .unwrap();
        store
            .put_own_commit_intent(&record(mid(2), gid(2)))
            .unwrap();

        assert_eq!(
            store.own_commit_intent(&mid(1)).unwrap(),
            Some(record(mid(1), gid(1))),
            "every field must survive the round trip"
        );
        let ids = |group_id: Option<&GroupId>| {
            store
                .list_own_commit_intents(group_id)
                .unwrap()
                .into_iter()
                .map(|intent| intent.commit_id)
                .collect::<Vec<_>>()
        };
        assert_eq!(ids(Some(&gid(1))), vec![mid(3), mid(1)]);
        assert_eq!(ids(None), vec![mid(3), mid(1), mid(2)]);

        store.delete_own_commit_intent(&mid(3)).unwrap();
        store
            .delete_own_commit_intent(&mid(3))
            .expect("deleting a consumed record is idempotent");
        assert_eq!(store.own_commit_intent(&mid(3)).unwrap(), None);
        assert_eq!(ids(Some(&gid(1))), vec![mid(1)]);

        // A record dies with its group.
        store.delete_group(&gid(2)).unwrap();
        assert_eq!(ids(None), vec![mid(1)]);
    }

    #[test]
    fn queued_outbound_writes_reuse_outer_engine_transaction() {
        use cgka_traits::storage::{StorageError, StorageProvider};

        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        store
            .put_queued_outbound_intent(&sample_queued_intent(mid(1), gid(1)))
            .unwrap();

        let result: Result<(), StorageError> = store.with_transaction(|storage| {
            storage.delete_queued_outbound_intent(&mid(1))?;
            storage.put_queued_outbound_intent(&sample_queued_intent(mid(2), gid(1)))?;
            Err(StorageError::Backend("force rollback".to_string()))
        });

        // Only the injected error proves both writes ran inside the
        // transaction: a nested-transaction failure is also `Backend`.
        assert!(
            matches!(&result, Err(StorageError::Backend(message)) if message == "force rollback"),
            "{result:?}"
        );
        let ids = store
            .list_queued_outbound_intents(&gid(1))
            .unwrap()
            .into_iter()
            .map(|intent| intent.id)
            .collect::<Vec<_>>();
        assert_eq!(ids, vec![mid(1)]);
    }

    // Regression for issue #484: the queued-outbound path is a real user
    // message-send write (`Engine::do_send` queues here when convergence is
    // unsettled). A concurrent writer on a SECOND connection to the same
    // database file holds the SQLite write lock until the first attempt has
    // failed with SQLITE_BUSY. The queued put/delete must retry-with-backoff
    // and succeed instead of bubbling "database is locked" to the send caller.
    #[test]
    fn queued_send_contention_is_retried_not_surfaced() {
        use crate::protocol::storage::write_contention::{Release, SharedDatabase};

        let db = SharedDatabase::new();
        let writer = db.open();
        writer.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        // Pre-seed an intent to delete under contention later.
        writer
            .put_queued_outbound_intent(&sample_queued_intent(mid(9), gid(1)))
            .unwrap();

        let blocker = db.hold_write_lock(Release::AfterAFailedAttempt, |_| {});
        writer
            .put_queued_outbound_intent(&sample_queued_intent(mid(1), gid(1)))
            .expect("contended queued put must succeed via busy retry, not surface as failure");
        blocker.join();

        let blocker = db.hold_write_lock(Release::AfterAFailedAttempt, |_| {});
        writer
            .delete_queued_outbound_intent(&mid(9))
            .expect("contended queued delete must succeed via busy retry, not surface as failure");
        blocker.join();

        let ids: Vec<_> = writer
            .list_queued_outbound_intents(&gid(1))
            .unwrap()
            .into_iter()
            .map(|queued| queued.id)
            .collect();
        assert_eq!(
            ids,
            vec![mid(1)],
            "the put persisted and the delete removed the pre-seeded intent after contention cleared"
        );
    }
}

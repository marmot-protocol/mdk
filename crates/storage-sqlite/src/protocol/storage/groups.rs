use super::record_codec::{decode_group, encode_group};
use crate::base::connection::CachedSql;
use crate::protocol::openmls_storage::mls_group_key;
use crate::{SqliteAccountStorage, SqliteResultExt, epoch_to_i64};
use cgka_traits::group::Group;
use cgka_traits::storage::{
    CommittedMembers, GroupStorage, StorageError, StorageResult, TransportGroupRoute,
};
use cgka_traits::types::{EpochId, GroupId};
use rusqlite::{OptionalExtension, params};

impl GroupStorage for SqliteAccountStorage {
    fn invitation_admission(
        &self,
        id: &GroupId,
    ) -> StorageResult<Option<cgka_traits::group::InvitationAdmission>> {
        let row: Option<(Vec<u8>, bool, Option<Vec<u8>>)> = self.lock()?.query_row_cached(
            "SELECT generation, created_locally, via_welcome FROM cgka_invitation_admissions WHERE group_id = ?1",
            params![id.as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        ).optional().storage()?;
        row.map(|(generation, created_locally, via_welcome)| {
            Ok(cgka_traits::group::InvitationAdmission {
                generation: generation
                    .try_into()
                    .map_err(|_| StorageError::Backend("invalid invitation admission".into()))?,
                created_locally,
                via_welcome: via_welcome.map(cgka_traits::MessageId::new),
            })
        })
        .transpose()
    }

    fn put_invitation_admission(
        &self,
        id: &GroupId,
        admission: Option<&cgka_traits::group::InvitationAdmission>,
    ) -> StorageResult<()> {
        let conn = self.lock()?;
        if let Some(admission) = admission {
            conn.execute_cached(
                "INSERT INTO cgka_invitation_admissions(group_id, generation, created_locally, via_welcome)
                 VALUES (?1, ?2, ?3, ?4) ON CONFLICT(group_id) DO UPDATE SET
                 generation = excluded.generation, created_locally = excluded.created_locally,
                 via_welcome = excluded.via_welcome",
                params![
                    id.as_slice(),
                    admission.generation.as_slice(),
                    admission.created_locally,
                    admission.via_welcome.as_ref().map(|message| message.as_slice()),
                ],
            )
            .storage()?;
        } else {
            conn.execute_cached(
                "DELETE FROM cgka_invitation_admissions WHERE group_id = ?1",
                params![id.as_slice()],
            )
            .storage()?;
        }
        Ok(())
    }

    fn forget_group_local(&self, id: &GroupId, at: cgka_traits::Timestamp) -> StorageResult<bool> {
        self.forget_group_local_data(&hex::encode(id.as_slice()), at)
    }

    fn is_group_forgotten(&self, id: &GroupId) -> StorageResult<bool> {
        self.lock()?
            .query_row_cached(
                "SELECT EXISTS(SELECT 1 FROM locally_forgotten_groups WHERE group_id = ?1 AND awaiting_welcome = 1)",
                params![id.as_slice()],
                |row| row.get(0),
            )
            .storage()
    }

    fn group_local_reset_cutoff(
        &self,
        id: &GroupId,
    ) -> StorageResult<Option<cgka_traits::Timestamp>> {
        self.lock()?
            .query_row_cached(
                "SELECT forgotten_at FROM locally_forgotten_groups WHERE group_id = ?1",
                params![id.as_slice()],
                |row| row.get::<_, i64>(0),
            )
            .optional()
            .storage()?
            .map(|at| crate::base::codec::i64_to_u64(at).map(cgka_traits::Timestamp))
            .transpose()
    }

    fn max_group_local_reset_cutoff(&self) -> StorageResult<Option<cgka_traits::Timestamp>> {
        self.lock()?
            .query_row_cached(
                "SELECT MAX(forgotten_at) FROM locally_forgotten_groups",
                [],
                |row| row.get::<_, Option<i64>>(0),
            )
            .storage()?
            .map(|at| crate::base::codec::i64_to_u64(at).map(cgka_traits::Timestamp))
            .transpose()
    }

    fn complete_group_local_reset(&self, id: &GroupId) -> StorageResult<()> {
        let conn = self.lock()?;
        crate::cross::groups::clear_media_barrier_on_rejoin(&conn, id)?;
        conn.execute_cached(
            "UPDATE locally_forgotten_groups SET awaiting_welcome = 0 WHERE group_id = ?1",
            params![id.as_slice()],
        )
        .storage()?;
        Ok(())
    }

    fn put_group_with_roster(
        &self,
        group: &Group,
        committed: &CommittedMembers,
    ) -> StorageResult<()> {
        // Joins a caller's `with_transaction` rather than beginning its own.
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            put_group_record(&conn, group)?;
            super::committed_rosters::write_committed_roster(&conn, &group.id, committed)?;
            Ok(())
        })
    }

    fn put_group_keeping_roster(&self, group: &Group) -> StorageResult<()> {
        let conn = self.lock()?;
        put_group_record(&conn, group)
    }

    fn get_group(&self, id: &GroupId) -> StorageResult<Group> {
        let record: Vec<u8> = self
            .lock()?
            .query_row_cached(
                "SELECT record FROM cgka_groups WHERE id = ?1",
                params![id.as_slice()],
                |row| row.get(0),
            )
            .optional()
            .storage()?
            .ok_or(StorageError::NotFound)?;
        decode_group(&record)
    }

    fn delete_group(&self, id: &GroupId) -> StorageResult<()> {
        // Joins a caller's `with_transaction` rather than beginning its own.
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            self.connection
                .note_openmls_group_write(&mls_group_key(id)?);
            if delete_group_tx(&conn, id)? == 0 {
                return Err(StorageError::NotFound);
            }
            Ok(())
        })
    }

    fn list_groups(&self) -> StorageResult<Vec<GroupId>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare_cached("SELECT id FROM cgka_groups ORDER BY id")
            .storage()?;
        stmt.query_map([], |row| row.get::<_, Vec<u8>>(0).map(GroupId::new))
            .storage()?
            .collect::<Result<Vec<_>, _>>()
            .storage()
    }

    fn list_group_records(&self) -> StorageResult<Vec<Group>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare_cached("SELECT record FROM cgka_groups ORDER BY id")
            .storage()?;
        let records = stmt
            .query_map([], |row| row.get::<_, Vec<u8>>(0))
            .storage()?
            .collect::<Result<Vec<_>, _>>()
            .storage()?;
        records.iter().map(|record| decode_group(record)).collect()
    }

    fn put_transport_group_route(
        &self,
        transport_group_id: &[u8],
        group_id: &GroupId,
        source_epoch: EpochId,
    ) -> StorageResult<()> {
        super::transport_routes::put(self, transport_group_id, group_id, source_epoch)
    }

    fn list_transport_group_routes(&self) -> StorageResult<Vec<TransportGroupRoute>> {
        super::transport_routes::list(self)
    }

    fn delete_transport_group_route(&self, transport_group_id: &[u8]) -> StorageResult<()> {
        super::transport_routes::delete_route(self, transport_group_id)
    }

    fn delete_transport_group_routes_below_epoch(
        &self,
        group_id: &GroupId,
        cutoff: EpochId,
    ) -> StorageResult<()> {
        super::transport_routes::delete_below_epoch(self, group_id, cutoff)
    }

    fn delete_transport_group_routes_for_group(&self, group_id: &GroupId) -> StorageResult<()> {
        super::transport_routes::delete_for_group(self, group_id)
    }

    fn record_group_reinit_lineage(
        &self,
        edge: &cgka_traits::group::GroupReInitLineageEdge,
    ) -> StorageResult<()> {
        super::reinit_lineage::record(self, edge)
    }

    fn reinit_successor(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Option<cgka_traits::group::GroupReInitLineageEdge>> {
        super::reinit_lineage::successor(self, group_id)
    }

    fn list_group_reinit_lineage(
        &self,
    ) -> StorageResult<Vec<cgka_traits::group::GroupReInitLineageEdge>> {
        super::reinit_lineage::list(self)
    }
}

impl SqliteAccountStorage {
    /// Test fixtures: write `group`'s record only, as
    /// [`GroupStorage::put_group_keeping_roster`] does. It writes no committed
    /// roster, so a group seeded this way has an unknown membership. Engine
    /// code is generic over its storage and cannot call this.
    #[cfg(any(test, feature = "test-support"))]
    pub fn put_group(&self, group: &Group) -> StorageResult<()> {
        let conn = self.lock()?;
        put_group_record(&conn, group)
    }
}

fn put_group_record(conn: &rusqlite::Connection, group: &Group) -> StorageResult<()> {
    let encoded = encode_group(group)?;
    conn.execute_cached(
        "INSERT INTO cgka_groups (id, epoch, record)
         VALUES (?1, ?2, ?3)
         ON CONFLICT(id) DO UPDATE SET
            epoch = excluded.epoch,
            record = excluded.record",
        params![
            group.id.as_slice(),
            epoch_to_i64(group.epoch)?,
            encoded.as_slice()
        ],
    )
    .storage()?;
    Ok(())
}

/// Runs in the caller's transaction: `delete_group`'s, or the local-forget
/// marker's and app wipe's.
pub(crate) fn delete_group_tx(tx: &rusqlite::Connection, id: &GroupId) -> StorageResult<usize> {
    let mls_group_key = mls_group_key(id)?;
    crate::cross::sibling_welcome_resends::delete_group_resends(tx, id)?;
    crate::cross::routes::delete_group_recovery_state(tx, id.as_slice())?;
    super::ratchet_tree_custody::condemn_group_blobs_tx(tx, id.as_slice(), "group_wiped", 0)?;
    let deleted = tx
        .execute_cached(
            "DELETE FROM cgka_groups WHERE id = ?1",
            params![id.as_slice()],
        )
        .storage()?;
    tx.execute_cached(
        "DELETE FROM pending_application_authority WHERE group_id=?1",
        params![id.as_slice()],
    )
    .storage()?;
    tx.execute_cached(
        "DELETE FROM pending_application_events WHERE group_id = ?1",
        params![id.as_slice()],
    )
    .storage()?;
    tx.execute_cached(
        "DELETE FROM openmls_values WHERE provider_version = ?1 AND group_key = ?2",
        params![openmls_traits::storage::CURRENT_VERSION, mls_group_key],
    )
    .storage()?;
    Ok(deleted)
}

#[cfg(test)]
mod tests {
    use crate::base::test_support::{
        TestGroupState, gid, mid, sample_group, sample_message, sample_queued_intent,
    };
    use crate::{SqliteAccountStorage, TransportReconciliationItem, TransportReconciliationRoute};
    use cgka_traits::capabilities::Capability;
    use cgka_traits::engine::GroupEvent;
    use cgka_traits::group::{DisbandTombstone, ProtocolProfile};
    use cgka_traits::storage::{
        ConvergencePolicyStorage, GroupStorage, MessageStorage, OutboundIntentStorage,
        StorageError, StorageProvider, TransportGroupRoute,
    };
    use cgka_traits::transport::Timestamp;
    use cgka_traits::types::{EpochId, MemberId};
    use openmls_traits::storage::StorageProvider as OpenMlsStorageProvider;

    #[test]
    fn list_group_records_returns_every_stored_record() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let first = sample_group(gid(1), 7, 3);
        let second = sample_group(gid(2), 4, 2);
        store.put_group(&first).unwrap();
        store.put_group(&second).unwrap();
        let records = store.list_group_records().unwrap();
        assert_eq!(records.len(), 2);
        assert!(records.contains(&first));
        assert!(records.contains(&second));
        assert_eq!(store.list_groups().unwrap(), vec![gid(1), gid(2)]);
    }

    #[test]
    fn invitation_admission_changes_join_the_callers_transaction() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let group = sample_group(gid(1), 1, 1);
        store.put_group(&group).unwrap();
        let admission = cgka_traits::group::InvitationAdmission {
            generation: [7; 32],
            created_locally: true,
            via_welcome: None,
        };
        store.lock().unwrap().execute_batch("CREATE TRIGGER refuse_admission_transaction BEFORE UPDATE ON cgka_groups BEGIN SELECT RAISE(ABORT, 'admission transaction rollback'); END;").unwrap();

        let result: Result<(), StorageError> = store.with_transaction(|storage| {
            storage.put_invitation_admission(&group.id, Some(&admission))?;
            storage.put_group(&group)
        });
        assert!(
            matches!(&result, Err(StorageError::Backend(reason)) if reason.contains("admission transaction rollback")),
            "{result:?}"
        );
        assert!(store.invitation_admission(&group.id).unwrap().is_none());

        store
            .put_invitation_admission(&group.id, Some(&admission))
            .unwrap();
        let result: Result<(), StorageError> = store.with_transaction(|storage| {
            storage.put_invitation_admission(&group.id, None)?;
            storage.put_group(&group)
        });
        assert!(
            matches!(&result, Err(StorageError::Backend(reason)) if reason.contains("admission transaction rollback")),
            "{result:?}"
        );
        assert_eq!(
            store.invitation_admission(&group.id).unwrap(),
            Some(admission)
        );
        store
            .lock()
            .unwrap()
            .execute_batch("DROP TRIGGER refuse_admission_transaction")
            .unwrap();
        store
            .with_transaction(|storage| storage.put_invitation_admission(&group.id, None))
            .unwrap();
        assert!(store.invitation_admission(&group.id).unwrap().is_none());
    }

    fn route(
        transport_group_id: [u8; 32],
        group_id: &cgka_traits::types::GroupId,
        source_epoch: u64,
    ) -> TransportGroupRoute {
        TransportGroupRoute {
            transport_group_id: transport_group_id.to_vec(),
            group_id: group_id.clone(),
            source_epoch: EpochId(source_epoch),
        }
    }

    fn sorted_routes(store: &SqliteAccountStorage) -> Vec<TransportGroupRoute> {
        let mut routes = store.list_transport_group_routes().unwrap();
        routes.sort_by(|a, b| a.transport_group_id.cmp(&b.transport_group_id));
        routes
    }

    fn record_reconciliation_item(
        store: &SqliteAccountStorage,
        route_id: [u8; 32],
        event_id: [u8; 32],
    ) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        store
            .app_storage()
            .record_reconciliation_items(std::iter::once((
                &TransportReconciliationRoute::Group(route_id),
                &TransportReconciliationItem {
                    event_id,
                    created_at: now,
                },
            )))
            .unwrap();
    }

    fn reconciliation_row_counts(store: &SqliteAccountStorage, route_id: [u8; 32]) -> (i64, i64) {
        let conn = store.lock().unwrap();
        let items = conn
            .query_row(
                "SELECT COUNT(*) FROM transport_reconciliation_items
                 WHERE route_kind = 1 AND route_id = ?1",
                [route_id.as_slice()],
                |row| row.get(0),
            )
            .unwrap();
        let state = conn
            .query_row(
                "SELECT COUNT(*) FROM transport_reconciliation_route_state
                 WHERE route_kind = 1 AND route_id = ?1",
                [route_id.as_slice()],
                |row| row.get(0),
            )
            .unwrap();
        (items, state)
    }

    #[test]
    fn transport_group_routes_roundtrip_and_rotation_keeps_prior_route() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let group = sample_group(gid(1), 1, 1);
        store.put_group(&group).unwrap();

        // Rotation overlap (mdk#740): both the prior and the current route
        // resolve to the group until the prior route is retired.
        store
            .put_transport_group_route(&[0xAA; 32], &group.id, EpochId(3))
            .unwrap();
        store
            .put_transport_group_route(&[0xBB; 32], &group.id, EpochId(4))
            .unwrap();
        assert_eq!(
            sorted_routes(&store),
            vec![
                route([0xAA; 32], &group.id, 3),
                route([0xBB; 32], &group.id, 4)
            ]
        );

        // Re-pointing an existing route replaces its target and refreshes its
        // source epoch, matching the in-memory index's insert semantics.
        let other = sample_group(gid(2), 1, 1);
        store.put_group(&other).unwrap();
        store
            .put_transport_group_route(&[0xBB; 32], &other.id, EpochId(9))
            .unwrap();
        assert_eq!(
            sorted_routes(&store),
            vec![
                route([0xAA; 32], &group.id, 3),
                route([0xBB; 32], &other.id, 9)
            ]
        );

        store
            .delete_transport_group_routes_for_group(&group.id)
            .unwrap();
        assert_eq!(sorted_routes(&store), vec![route([0xBB; 32], &other.id, 9)]);
    }

    #[test]
    fn transport_group_route_retirement_is_per_route_and_per_epoch_window() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let group = sample_group(gid(1), 1, 1);
        store.put_group(&group).unwrap();
        let bystander = sample_group(gid(2), 1, 1);
        store.put_group(&bystander).unwrap();

        store
            .put_transport_group_route(&[0x01; 32], &group.id, EpochId(2))
            .unwrap();
        store
            .put_transport_group_route(&[0x02; 32], &group.id, EpochId(7))
            .unwrap();
        store
            .put_transport_group_route(&[0x03; 32], &group.id, EpochId(12))
            .unwrap();
        store
            .put_transport_group_route(&[0x04; 32], &bystander.id, EpochId(1))
            .unwrap();
        for route_id in [[0x01; 32], [0x02; 32], [0x03; 32], [0x04; 32]] {
            record_reconciliation_item(&store, route_id, route_id);
        }

        // Bulk retirement below the retention cutoff touches only the named
        // group; the bystander's old route survives.
        store
            .delete_transport_group_routes_below_epoch(&group.id, EpochId(7))
            .unwrap();
        assert_eq!(
            sorted_routes(&store),
            vec![
                route([0x02; 32], &group.id, 7),
                route([0x03; 32], &group.id, 12),
                route([0x04; 32], &bystander.id, 1),
            ]
        );
        assert_eq!(reconciliation_row_counts(&store, [0x01; 32]), (0, 0));
        assert_eq!(reconciliation_row_counts(&store, [0x04; 32]), (1, 1));

        // Single-route retirement.
        store.delete_transport_group_route(&[0x02; 32]).unwrap();
        assert_eq!(
            sorted_routes(&store),
            vec![
                route([0x03; 32], &group.id, 12),
                route([0x04; 32], &bystander.id, 1),
            ]
        );
        assert_eq!(reconciliation_row_counts(&store, [0x02; 32]), (0, 0));
        assert_eq!(reconciliation_row_counts(&store, [0x03; 32]), (1, 1));
    }

    #[test]
    fn transport_group_route_retirement_joins_the_callers_transaction() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let group = sample_group(gid(1), 1, 1);
        store.put_group(&group).unwrap();
        store
            .put_transport_group_route(&[0xAA; 32], &group.id, EpochId(1))
            .unwrap();
        record_reconciliation_item(&store, [0xAA; 32], [0xBB; 32]);

        let result: Result<(), StorageError> = store.with_transaction(|storage| {
            storage.delete_transport_group_route(&[0xAA; 32])?;
            Err(StorageError::Backend("force rollback".to_string()))
        });

        // Only the injected error proves the retirement ran inside the
        // transaction: a nested-transaction failure is also `Backend`.
        assert!(
            matches!(&result, Err(StorageError::Backend(message)) if message == "force rollback"),
            "{result:?}"
        );
        assert_eq!(sorted_routes(&store), vec![route([0xAA; 32], &group.id, 1)]);
        assert_eq!(reconciliation_row_counts(&store, [0xAA; 32]), (1, 1));
    }

    #[test]
    fn group_roundtrip_preserves_every_field() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let mut group = sample_group(gid(1), 7, 3);
        // Every field away from its default, so a codec that drops one fails.
        group.required_capabilities.insert(Capability::Proposal(10));
        group.protocol_profile = ProtocolProfile::Current;
        group.removed = true;
        group.unrecoverable = true;
        group.disbanded = Some(DisbandTombstone {
            epoch: EpochId(7),
            actor: MemberId::new(vec![5; 4]),
            origin_commit_id: Some(mid(3)),
            commit_digest: [0x1d; 32],
            local_was_committer_leaf: true,
            former_members: group.members.clone(),
            announced: true,
        });
        group.join_epoch = EpochId(2);
        group.local_copy_install_epoch = EpochId(4);
        group.local_copy_welcome_created_at = Some(Timestamp(1_800_000_000));
        group.local_copy_welcome_created_at_is_lower_bound = true;
        store.put_group(&group).unwrap();
        assert_eq!(store.get_group(&group.id).unwrap(), group);
    }

    #[test]
    fn pre_profile_group_record_reopens_as_legacy() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let group = sample_group(gid(1), 7, 3);
        let mut record = serde_json::to_value(&group).unwrap();
        record.as_object_mut().unwrap().remove("protocol_profile");
        let bytes = serde_json::to_vec(&record).unwrap();
        store
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO cgka_groups (id, epoch, record) VALUES (?1, ?2, ?3)",
                rusqlite::params![group.id.as_slice(), 7, bytes],
            )
            .unwrap();

        let reopened = store.get_group(&group.id).unwrap();
        assert_eq!(reopened, group);
    }

    #[test]
    fn corrupt_present_group_profile_fails_closed() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let group = sample_group(gid(1), 7, 3);
        let mut record = serde_json::to_value(&group).unwrap();
        record["protocol_profile"] = serde_json::json!("nope");
        let bytes = serde_json::to_vec(&record).unwrap();
        store
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO cgka_groups (id, epoch, record) VALUES (?1, ?2, ?3)",
                rusqlite::params![group.id.as_slice(), 7, bytes],
            )
            .unwrap();

        let error = store
            .get_group(&group.id)
            .expect_err("a present corrupt profile must not fall through the serde default");
        assert!(
            matches!(&error, StorageError::Serialization(message) if message.contains("unknown variant")),
            "unexpected error: {error:?}"
        );
    }

    #[test]
    fn group_update_preserves_foreign_key_owned_rows() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let group = sample_group(gid(1), 0, 1);
        store.put_group(&group).unwrap();
        let message = sample_message(mid(1), group.id.clone(), 0);
        store.put_message(&message).unwrap();
        store
            .put_pending_application_event(&GroupEvent::MessageReceived {
                authority: None,
                group_id: group.id.clone(),
                message_id: message.id.clone(),
                sender: MemberId::new(vec![7; 32]),
                sender_leaf_index: None,
                epoch: EpochId(0),
                payload: b"authenticated chat".to_vec(),
                retention: None,
                encrypted_media_secret: None,
            })
            .unwrap();
        store
            .put_queued_outbound_intent(&sample_queued_intent(mid(2), group.id.clone()))
            .unwrap();
        store.put_convergence_policy(&group.id, b"policy").unwrap();
        store.create_group_snapshot(&group.id, "anchor").unwrap();

        store.put_group(&sample_group(gid(1), 1, 1)).unwrap();

        assert_eq!(store.list_messages(&group.id, EpochId(0)).unwrap().len(), 1);
        assert_eq!(
            store.list_queued_outbound_intents(&group.id).unwrap().len(),
            1
        );
        assert!(store.convergence_policy(&group.id).unwrap().is_some());
        assert_eq!(
            store.list_group_snapshots(&group.id).unwrap(),
            vec!["anchor".to_owned()]
        );
    }

    #[test]
    fn group_delete_cascades_messages_queued_policy_and_openmls_group_state() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let group = sample_group(gid(1), 0, 1);
        store.put_group(&group).unwrap();
        store
            .put_message(&sample_message(mid(1), group.id.clone(), 0))
            .unwrap();
        store
            .put_pending_application_event(&GroupEvent::MessageReceived {
                authority: None,
                group_id: group.id.clone(),
                message_id: mid(1),
                sender: MemberId::new(vec![7; 32]),
                sender_leaf_index: None,
                epoch: EpochId(0),
                payload: b"authenticated chat".to_vec(),
                retention: None,
                encrypted_media_secret: None,
            })
            .unwrap();
        store
            .put_queued_outbound_intent(&sample_queued_intent(mid(2), group.id.clone()))
            .unwrap();
        store.put_convergence_policy(&group.id, b"policy").unwrap();
        let mls_group_id = openmls::group::GroupId::from_slice(group.id.as_slice());
        store
            .mls_storage()
            .write_group_state(&mls_group_id, &TestGroupState(b"epoch-0".to_vec()))
            .unwrap();
        store
            .put_transport_group_route(&[0xCC; 32], &group.id, EpochId(1))
            .unwrap();
        record_reconciliation_item(&store, [0xCC; 32], [0xDD; 32]);

        store.delete_group(&group.id).unwrap();

        assert!(
            store
                .list_messages(&group.id, EpochId(0))
                .unwrap()
                .is_empty()
        );
        assert!(store.list_pending_application_events().unwrap().is_empty());
        assert!(
            store
                .list_queued_outbound_intents(&group.id)
                .unwrap()
                .is_empty()
        );
        assert!(store.convergence_policy(&group.id).unwrap().is_none());
        let state: Option<TestGroupState> = store.mls_storage().group_state(&mls_group_id).unwrap();
        assert!(state.is_none());
        assert!(store.list_transport_group_routes().unwrap().is_empty());
        assert_eq!(reconciliation_row_counts(&store, [0xCC; 32]), (0, 0));
        assert!(matches!(
            store.delete_group(&group.id),
            Err(StorageError::NotFound)
        ));
    }

    #[test]
    fn group_delete_joins_the_callers_transaction() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let group = sample_group(gid(1), 0, 1);
        store.put_group(&group).unwrap();
        let mls_group_id = openmls::group::GroupId::from_slice(group.id.as_slice());
        store
            .mls_storage()
            .write_group_state(&mls_group_id, &TestGroupState(b"epoch-0".to_vec()))
            .unwrap();

        let result: Result<(), StorageError> = store.with_transaction(|storage| {
            storage.delete_group(&group.id)?;
            Err(StorageError::Backend("force rollback".to_string()))
        });
        assert!(
            matches!(&result, Err(StorageError::Backend(message)) if message == "force rollback"),
            "{result:?}"
        );
        assert_eq!(store.get_group(&group.id).unwrap(), group);
        let state: Option<TestGroupState> = store.mls_storage().group_state(&mls_group_id).unwrap();
        assert!(state.is_some());

        store
            .with_transaction(|storage| storage.delete_group(&group.id))
            .unwrap();
        assert!(matches!(
            store.get_group(&group.id),
            Err(StorageError::NotFound)
        ));
        let state: Option<TestGroupState> = store.mls_storage().group_state(&mls_group_id).unwrap();
        assert!(state.is_none());
    }

    #[test]
    fn legacy_json_and_binary_group_records_coexist_with_snapshots_and_wipe() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let legacy_group = sample_group(gid(1), 5, 4);
        let binary_group = sample_group(gid(2), 8, 4);

        // Seed gid(1) directly as legacy JSON, and write gid(2) via put_group (MDKGR v1).
        store
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO cgka_groups (id, epoch, record) VALUES (?1, ?2, ?3)",
                rusqlite::params![
                    legacy_group.id.as_slice(),
                    5_i64,
                    serde_json::to_vec(&legacy_group).unwrap(),
                ],
            )
            .unwrap();
        store.put_group(&binary_group).unwrap();

        let stored_binary: Vec<u8> = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT record FROM cgka_groups WHERE id = ?1",
                rusqlite::params![binary_group.id.as_slice()],
                |row| row.get(0),
            )
            .unwrap();
        assert!(stored_binary.starts_with(b"MDKGR\0\x01"));

        assert_eq!(store.get_group(&legacy_group.id).unwrap(), legacy_group);
        assert_eq!(store.get_group(&binary_group.id).unwrap(), binary_group);
        assert_eq!(
            store.list_group_records().unwrap(),
            vec![legacy_group.clone(), binary_group.clone()]
        );

        // Snapshot capture reads legacy JSON group and writes MDKS v3; rollback upgrades row to MDKGR v1.
        store
            .create_group_snapshot(&legacy_group.id, "from-legacy")
            .unwrap();
        let snapshot_blob: Vec<u8> = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT snapshot FROM cgka_group_snapshots WHERE group_id = ?1 AND name = 'from-legacy'",
                rusqlite::params![legacy_group.id.as_slice()],
                |row| row.get(0),
            )
            .unwrap();
        assert!(snapshot_blob.starts_with(b"MDKS\0\x03"));
        store
            .rollback_group_to_snapshot(&legacy_group.id, "from-legacy")
            .unwrap();
        assert_eq!(store.get_group(&legacy_group.id).unwrap(), legacy_group);
        let upgraded: Vec<u8> = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT record FROM cgka_groups WHERE id = ?1",
                rusqlite::params![legacy_group.id.as_slice()],
                |row| row.get(0),
            )
            .unwrap();
        assert!(upgraded.starts_with(b"MDKGR\0\x01"));

        // Wipe/reinit checks decode binary group records cleanly.
        let conn = store.lock().unwrap();
        assert!(
            !crate::protocol::storage::reinit_lineage::has_reinitialized_state_tx(
                &conn,
                &binary_group.id
            )
            .unwrap()
        );
        drop(conn);
        store
            .delete_local_group_data(&hex::encode(binary_group.id.as_slice()))
            .unwrap();
    }
}

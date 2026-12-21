use crate::base::codec::{epoch_to_i64, i64_to_u64, u64_to_i64};
use crate::base::connection::CachedSql;
use crate::{SqliteAccountStorage, SqliteResultExt};
use cgka_traits::group::GroupReInitLineageEdge;
use cgka_traits::storage::{StorageError, StorageResult};
use cgka_traits::transport::Timestamp;
use cgka_traits::types::{EpochId, GroupId};
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::HashSet;

pub(crate) fn row_to_lineage_edge(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<GroupReInitLineageEdge> {
    let predecessor_group_id = GroupId::new(row.get::<_, Vec<u8>>(0)?);
    let successor_group_id = GroupId::new(row.get::<_, Vec<u8>>(1)?);
    let old_group_epoch_i64 = row.get::<_, i64>(2)?;
    let new_ciphersuite_i64 = row.get::<_, i64>(3)?;
    let authenticated_at_i64 = row.get::<_, i64>(4)?;
    let old_group_epoch = i64_to_u64(old_group_epoch_i64).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(2, rusqlite::types::Type::Integer, Box::new(err))
    })?;
    let new_ciphersuite = u16::try_from(new_ciphersuite_i64).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(3, rusqlite::types::Type::Integer, Box::new(err))
    })?;
    let authenticated_at = i64_to_u64(authenticated_at_i64).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(4, rusqlite::types::Type::Integer, Box::new(err))
    })?;
    Ok(GroupReInitLineageEdge {
        predecessor_group_id,
        successor_group_id,
        old_group_epoch: EpochId(old_group_epoch),
        new_ciphersuite,
        authenticated_at: Timestamp(authenticated_at),
    })
}

pub(crate) fn reinit_successor_tx(
    conn: &Connection,
    group_id: &GroupId,
) -> StorageResult<Option<GroupReInitLineageEdge>> {
    conn.query_row_cached(
        "SELECT predecessor_group_id, successor_group_id, old_group_epoch, new_ciphersuite, authenticated_at
         FROM cgka_group_reinit_lineage
         WHERE predecessor_group_id = ?1",
        params![group_id.as_slice()],
        row_to_lineage_edge,
    )
    .optional()
    .storage()
}

pub(crate) fn reinit_predecessor_tx(
    conn: &Connection,
    group_id: &GroupId,
) -> StorageResult<Option<GroupReInitLineageEdge>> {
    conn.query_row_cached(
        "SELECT predecessor_group_id, successor_group_id, old_group_epoch, new_ciphersuite, authenticated_at
         FROM cgka_group_reinit_lineage
         WHERE successor_group_id = ?1",
        params![group_id.as_slice()],
        row_to_lineage_edge,
    )
    .optional()
    .storage()
}

pub(crate) fn record_group_reinit_lineage_tx(
    conn: &Connection,
    edge: &GroupReInitLineageEdge,
) -> StorageResult<()> {
    if edge.predecessor_group_id.as_slice().is_empty()
        || edge.successor_group_id.as_slice().is_empty()
    {
        return Err(StorageError::Backend(
            "reinit lineage group ids must be non-empty".into(),
        ));
    }
    if edge.predecessor_group_id == edge.successor_group_id {
        return Err(StorageError::Backend(
            "reinit lineage self-edge rejected".into(),
        ));
    }

    if let Some(existing) = reinit_successor_tx(conn, &edge.predecessor_group_id)? {
        if existing.successor_group_id == edge.successor_group_id
            && existing.old_group_epoch == edge.old_group_epoch
            && existing.new_ciphersuite == edge.new_ciphersuite
        {
            return Ok(());
        }
        return Err(StorageError::AlreadyExists);
    }

    if reinit_predecessor_tx(conn, &edge.successor_group_id)?.is_some() {
        return Err(StorageError::AlreadyExists);
    }

    // Walk forward from `successor_group_id` to guarantee acyclicity.
    let mut visited = HashSet::new();
    let mut cursor = edge.successor_group_id.clone();
    visited.insert(cursor.clone());
    while let Some(next_edge) = reinit_successor_tx(conn, &cursor)? {
        if next_edge.successor_group_id == edge.predecessor_group_id {
            return Err(StorageError::Backend(
                "reinit lineage cycle rejected".into(),
            ));
        }
        if !visited.insert(next_edge.successor_group_id.clone()) {
            return Err(StorageError::Corruption(
                "existing cycle detected in cgka_group_reinit_lineage".into(),
            ));
        }
        cursor = next_edge.successor_group_id;
    }

    conn.execute_cached(
        "INSERT INTO cgka_group_reinit_lineage (
            predecessor_group_id,
            successor_group_id,
            old_group_epoch,
            new_ciphersuite,
            authenticated_at
        ) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            edge.predecessor_group_id.as_slice(),
            edge.successor_group_id.as_slice(),
            epoch_to_i64(edge.old_group_epoch)?,
            i64::from(edge.new_ciphersuite),
            u64_to_i64(edge.authenticated_at.0)?,
        ],
    )
    .storage()?;
    Ok(())
}

pub(crate) fn list_group_reinit_lineage_tx(
    conn: &Connection,
) -> StorageResult<Vec<GroupReInitLineageEdge>> {
    let mut stmt = conn
        .prepare_cached(
            "SELECT predecessor_group_id, successor_group_id, old_group_epoch, new_ciphersuite, authenticated_at
             FROM cgka_group_reinit_lineage
             ORDER BY authenticated_at ASC, predecessor_group_id ASC",
        )
        .storage()?;
    stmt.query_map([], row_to_lineage_edge)
        .storage()?
        .collect::<Result<Vec<_>, _>>()
        .storage()
}

pub(crate) fn has_reinitialized_state_tx(
    conn: &Connection,
    group_id: &GroupId,
) -> StorageResult<bool> {
    if reinit_successor_tx(conn, group_id)?.is_some() {
        return Ok(true);
    }
    Ok(reinit_tombstone(conn, group_id)?.is_some())
}

/// `group_id`'s `ReInit` tombstone, without its secrets, while this device
/// has recorded no successor for it. `None` once a successor is recorded, and
/// for a group that was never reinitialized or whose record does not decode.
pub(crate) fn reinit_tombstone_awaiting_successor_tx(
    conn: &Connection,
    group_id: &GroupId,
) -> StorageResult<Option<cgka_traits::group::ReInitTombstone>> {
    if reinit_successor_tx(conn, group_id)?.is_some() {
        return Ok(None);
    }
    Ok(reinit_tombstone(conn, group_id)?.map(cgka_traits::group::ReInitTombstone::without_secrets))
}

fn reinit_tombstone(
    conn: &Connection,
    group_id: &GroupId,
) -> StorageResult<Option<cgka_traits::group::ReInitTombstone>> {
    let record: Option<Vec<u8>> = conn
        .query_row_cached(
            "SELECT record FROM cgka_groups WHERE id = ?1",
            params![group_id.as_slice()],
            |row| row.get(0),
        )
        .optional()
        .storage()?;
    Ok(record
        .and_then(|record| super::record_codec::decode_group(&record).ok())
        .and_then(|group| group.reinitialized))
}

pub(crate) fn record(
    storage: &SqliteAccountStorage,
    edge: &GroupReInitLineageEdge,
) -> StorageResult<()> {
    storage.connection.with_transaction(|| {
        let conn = storage.lock()?;
        record_group_reinit_lineage_tx(&conn, edge)
    })
}

pub(crate) fn successor(
    storage: &SqliteAccountStorage,
    group_id: &GroupId,
) -> StorageResult<Option<GroupReInitLineageEdge>> {
    let conn = storage.lock()?;
    reinit_successor_tx(&conn, group_id)
}

pub(crate) fn list(storage: &SqliteAccountStorage) -> StorageResult<Vec<GroupReInitLineageEdge>> {
    let conn = storage.lock()?;
    list_group_reinit_lineage_tx(&conn)
}

#[cfg(test)]
mod tests {
    use crate::SqliteAccountStorage;
    use crate::base::test_support::{gid, sample_group};
    use cgka_traits::group::GroupReInitLineageEdge;
    use cgka_traits::storage::{GroupStorage, StorageError};
    use cgka_traits::transport::Timestamp;
    use cgka_traits::types::EpochId;

    fn edge(
        predecessor: u8,
        successor: u8,
        epoch: u64,
        ciphersuite: u16,
        authenticated_at: u64,
    ) -> GroupReInitLineageEdge {
        GroupReInitLineageEdge {
            predecessor_group_id: gid(predecessor),
            successor_group_id: gid(successor),
            old_group_epoch: EpochId(epoch),
            new_ciphersuite: ciphersuite,
            authenticated_at: Timestamp(authenticated_at),
        }
    }

    #[test]
    fn reinit_lineage_supports_multihop_idempotency_and_survives_group_deletion() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let g1 = gid(1);
        let g2 = gid(2);
        let g3 = gid(3);
        let e12 = edge(1, 2, 4, 0x0021, 100);
        let e23 = edge(2, 3, 9, 0x0022, 200);

        store.record_group_reinit_lineage(&e12).unwrap();
        // Idempotent replay succeeds without modifying state
        store.record_group_reinit_lineage(&e12).unwrap();
        store.record_group_reinit_lineage(&e23).unwrap();

        assert_eq!(store.reinit_successor(&g1).unwrap(), Some(e12.clone()));
        assert_eq!(store.reinit_successor(&g2).unwrap(), Some(e23.clone()));
        assert_eq!(store.reinit_successor(&g3).unwrap(), None);
        assert_eq!(
            store.list_group_reinit_lineage().unwrap(),
            vec![e12.clone(), e23.clone()]
        );

        // Deleting g1's MLS group row does not erase authenticated protocol lineage.
        store.put_group(&sample_group(g1.clone(), 4, 2)).unwrap();
        store.delete_group(&g1).unwrap();
        assert_eq!(store.reinit_successor(&g1).unwrap(), Some(e12.clone()));
        assert_eq!(store.reinit_successor(&g2).unwrap(), Some(e23.clone()));
        assert_eq!(store.list_group_reinit_lineage().unwrap(), vec![e12, e23]);
    }

    #[test]
    fn reinit_lineage_rejects_cycles_self_edges_and_conflicts() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let first = edge(1, 2, 4, 0x0021, 100);
        let second = edge(2, 3, 7, 0x0022, 200);
        store.record_group_reinit_lineage(&first).unwrap();
        store.record_group_reinit_lineage(&second).unwrap();

        // Self edge rejected
        assert!(matches!(
            store.record_group_reinit_lineage(&edge(4, 4, 1, 0x0001, 10)),
            Err(StorageError::Backend(reason)) if reason == "reinit lineage self-edge rejected"
        ));
        // Conflicting successor for existing predecessor rejected
        assert!(matches!(
            store.record_group_reinit_lineage(&edge(1, 4, 4, 0x0021, 100)),
            Err(StorageError::AlreadyExists)
        ));
        // Conflicting predecessor for existing successor rejected
        assert!(matches!(
            store.record_group_reinit_lineage(&edge(4, 2, 4, 0x0021, 100)),
            Err(StorageError::AlreadyExists)
        ));
        // Conflicting metadata on same pair rejected
        assert!(matches!(
            store.record_group_reinit_lineage(&edge(1, 2, 5, 0x0021, 100)),
            Err(StorageError::AlreadyExists)
        ));
        // Cycle G3 -> G1 rejected
        assert!(matches!(
            store.record_group_reinit_lineage(&edge(3, 1, 9, 0x0001, 300)),
            Err(StorageError::Backend(reason)) if reason == "reinit lineage cycle rejected"
        ));
        assert_eq!(
            store.list_group_reinit_lineage().unwrap(),
            vec![first, second]
        );
    }
}

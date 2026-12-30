use crate::base::connection::CachedSql;
use crate::{SqliteAccountStorage, SqliteResultExt};
use cgka_traits::storage::{MemberValidationCacheStorage, StorageResult};
use cgka_traits::types::GroupId;
use rusqlite::{OptionalExtension, params};

fn put_marker(conn: &rusqlite::Connection, group_id: &GroupId, marker: &[u8]) -> StorageResult<()> {
    conn.execute_cached(
        "INSERT OR REPLACE INTO cgka_member_validation_cache (group_id, marker)
         VALUES (?1, ?2)",
        params![group_id.as_slice(), marker],
    )
    .storage()?;
    Ok(())
}

impl MemberValidationCacheStorage for SqliteAccountStorage {
    fn try_put_validated_tree_markers(&self, markers: &[(GroupId, u64, Vec<u8>)]) {
        if markers.is_empty() || markers.len() > 4 {
            return;
        }
        self.connection.try_cache_write(|conn| {
            for (id, generation, marker) in markers {
                if self.mls_group_write_generation_on(conn, id) == Some(*generation) {
                    put_marker(conn, id, marker)?;
                }
            }
            Ok(())
        });
    }

    fn put_validated_tree_marker(&self, group_id: &GroupId, marker: &[u8]) -> StorageResult<()> {
        put_marker(&*self.lock()?, group_id, marker)
    }

    fn validated_tree_marker(&self, group_id: &GroupId) -> StorageResult<Option<Vec<u8>>> {
        self.lock()?
            .query_row_cached(
                "SELECT marker FROM cgka_member_validation_cache WHERE group_id = ?1",
                params![group_id.as_slice()],
                |row| row.get(0),
            )
            .optional()
            .storage()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SqlCipherKey;
    use crate::base::test_support::{gid, sample_group};
    use cgka_traits::storage::{CommittedMembers, GroupStorage, StorageProvider};
    use std::time::{Duration, Instant};

    #[test]
    fn marker_flush_skips_a_busy_writer_and_restores_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("markers.sqlite");
        let key = SqlCipherKey::raw([42; 32]);
        let open = || SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        let db = open();
        let writer = open();
        let group = sample_group(gid(1), 1, 1);
        db.put_group_with_roster(&group, &CommittedMembers::of_members(&group.members))
            .unwrap();
        db.lock()
            .unwrap()
            .busy_timeout(Duration::from_millis(3100))
            .unwrap();
        let generation = db.mls_group_write_generation(&group.id).unwrap();
        let flush = || {
            db.try_put_validated_tree_markers(&[(
                group.id.clone(),
                generation,
                b"verified".to_vec(),
            )])
        };
        let timeout = || {
            db.lock()
                .unwrap()
                .query_row("PRAGMA busy_timeout", [], |row| row.get::<_, i64>(0))
                .unwrap()
        };
        writer
            .with_transaction(|_| {
                let started = Instant::now();
                flush();
                assert!(
                    started.elapsed() < Duration::from_secs(2),
                    "optional flush waited {:?}",
                    started.elapsed()
                );
                assert_eq!(timeout(), 3100);
                assert_eq!(db.validated_tree_marker(&group.id)?, None);
                Ok::<_, cgka_traits::storage::StorageError>(())
            })
            .unwrap();
        db.with_transaction(|_| {
            flush();
            assert_eq!(db.validated_tree_marker(&group.id)?, None);
            Ok::<_, cgka_traits::storage::StorageError>(())
        })
        .unwrap();
        // Another connection advanced the generation between validation
        // and flush. Only a fresh validation may fill the cache now.
        writer.put_group_keeping_roster(&group).unwrap();
        let current = db.mls_group_write_generation(&group.id).unwrap();
        assert_ne!(current, generation);
        flush();
        assert_eq!(db.validated_tree_marker(&group.id).unwrap(), None);
        db.try_put_validated_tree_markers(&[(group.id.clone(), current, b"verified".to_vec())]);
        assert_eq!(timeout(), 3100);
        assert_eq!(
            db.validated_tree_marker(&group.id).unwrap().unwrap(),
            b"verified"
        );
    }
}

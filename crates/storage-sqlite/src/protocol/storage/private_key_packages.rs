//! The private KeyPackages this device issued to its siblings (mdk#2628 item
//! 3.4b). See migration 0140. The engine keeps each row in step with its
//! OpenMLS private bundle.

use crate::base::connection::CachedSql;
use crate::{SqliteAccountStorage, SqliteResultExt, deserialize, serialize, u64_to_i64};
use cgka_traits::storage::{IssuedPrivateKeyPackage, PrivateKeyPackageStorage, StorageResult};
use rusqlite::params;

impl PrivateKeyPackageStorage for SqliteAccountStorage {
    fn put_issued_private_key_package(
        &self,
        record: &IssuedPrivateKeyPackage,
    ) -> StorageResult<()> {
        self.lock()?
            .execute_cached(
                "INSERT OR REPLACE INTO cgka_private_key_packages
                     (key_package_ref, issued_at, record)
                 VALUES (?1, ?2, ?3)",
                params![
                    record.key_package_ref,
                    u64_to_i64(record.issued_at)?,
                    serialize(record)?
                ],
            )
            .storage()?;
        Ok(())
    }

    fn issued_private_key_package(
        &self,
        key_package_ref: &[u8],
    ) -> StorageResult<Option<IssuedPrivateKeyPackage>> {
        super::read_record(
            &*self.lock()?,
            "SELECT record FROM cgka_private_key_packages WHERE key_package_ref = ?1",
            params![key_package_ref],
            deserialize,
        )
    }

    fn list_issued_private_key_packages(&self) -> StorageResult<Vec<IssuedPrivateKeyPackage>> {
        self.list_records(
            "SELECT record FROM cgka_private_key_packages
                 ORDER BY issued_at, key_package_ref",
            [],
            deserialize,
        )
    }

    fn delete_issued_private_key_package(&self, key_package_ref: &[u8]) -> StorageResult<()> {
        self.lock()?
            .execute_cached(
                "DELETE FROM cgka_private_key_packages WHERE key_package_ref = ?1",
                params![key_package_ref],
            )
            .storage()?;
        Ok(())
    }
}

pub(crate) fn delete_reinit_offers_for_group_tx(
    tx: &rusqlite::Connection,
    group_id: &cgka_traits::GroupId,
) -> StorageResult<usize> {
    let mut stmt = tx
        .prepare_cached(
            "SELECT key_package_ref, record FROM cgka_private_key_packages
             ORDER BY issued_at, key_package_ref",
        )
        .storage()?;
    let rows = stmt
        .query_map([], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
        })
        .storage()?
        .collect::<Result<Vec<_>, _>>()
        .storage()?;
    drop(stmt);

    let mut refs_to_delete = std::collections::BTreeSet::new();
    for (kp_ref, record_bytes) in rows {
        let Ok(record) = deserialize::<IssuedPrivateKeyPackage>(&record_bytes) else {
            continue;
        };
        let matches_group = match &record.kind {
            cgka_traits::storage::PrivateKeyPackageKind::ReInitOffer { old_group_id, .. } => {
                old_group_id == group_id
            }
            cgka_traits::storage::PrivateKeyPackageKind::SiblingRecovery {
                group_id: target_group,
                ..
            }
            | cgka_traits::storage::PrivateKeyPackageKind::AccountInboxRecovery {
                group_id: target_group,
            } => target_group == group_id,
            cgka_traits::storage::PrivateKeyPackageKind::Sibling => false,
        };
        if matches_group {
            refs_to_delete.insert(kp_ref);
        }
    }
    if refs_to_delete.is_empty() {
        return Ok(0);
    }
    crate::protocol::openmls_storage::SqliteOpenMlsStorage::delete_key_packages_and_wrap_keys_by_raw_refs_tx(
        tx,
        &refs_to_delete,
    )?;
    let mut deleted = 0usize;
    for kp_ref in refs_to_delete {
        deleted = deleted.saturating_add(
            tx.execute_cached(
                "DELETE FROM cgka_private_key_packages WHERE key_package_ref = ?1",
                params![kp_ref],
            )
            .storage()?,
        );
    }
    Ok(deleted)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn issued(reference: u8, issued_at: u64) -> IssuedPrivateKeyPackage {
        IssuedPrivateKeyPackage {
            key_package_ref: vec![reference; 32],
            recipient_slot: [7; 32],
            not_before: 10,
            not_after: 20,
            key_package: vec![1, 2, 3],
            issued_at,
            hand_off_queued: false,
            counted: true,
            request_id: None,
            kind: Default::default(),
        }
    }

    #[test]
    fn issued_private_key_packages_list_oldest_first() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let mut answered = issued(2, 5);
        answered.request_id = Some(cgka_traits::MessageId::new(vec![9; 32]));
        store.put_issued_private_key_package(&issued(1, 6)).unwrap();
        store.put_issued_private_key_package(&answered).unwrap();
        let mut queued = issued(1, 6);
        queued.hand_off_queued = true;
        store.put_issued_private_key_package(&queued).unwrap();

        let listed = store.list_issued_private_key_packages().unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0], answered);
        assert!(listed[1].hand_off_queued);
        assert_eq!(
            store.issued_private_key_package(&[2; 32]).unwrap(),
            Some(answered)
        );
        store.delete_issued_private_key_package(&[2; 32]).unwrap();
        assert_eq!(store.issued_private_key_package(&[2; 32]).unwrap(), None);
        assert_eq!(store.list_issued_private_key_packages().unwrap().len(), 1);
    }
}

use crate::base::connection::CachedSql;
use crate::{SqliteAccountStorage, SqliteResultExt, deserialize, serialize};
use cgka_traits::storage::{AccountDeviceSignerBinding, AccountDeviceSignerStorage, StorageResult};
use cgka_traits::types::MemberId;
use rusqlite::{OptionalExtension, params};

impl AccountDeviceSignerStorage for SqliteAccountStorage {
    fn put_account_device_signer(&self, binding: &AccountDeviceSignerBinding) -> StorageResult<()> {
        self.lock()?
            .execute_cached(
                "INSERT OR REPLACE INTO cgka_account_device_signers (marmot_identity, record)
                 VALUES (?1, ?2)",
                params![binding.marmot_identity.as_slice(), serialize(binding)?],
            )
            .storage()?;
        Ok(())
    }

    fn account_device_signer(
        &self,
        marmot_identity: &MemberId,
    ) -> StorageResult<Option<AccountDeviceSignerBinding>> {
        let record: Option<Vec<u8>> = self
            .lock()?
            .query_row_cached(
                "SELECT record FROM cgka_account_device_signers WHERE marmot_identity = ?1",
                params![marmot_identity.as_slice()],
                |row| row.get(0),
            )
            .optional()
            .storage()?;
        record.as_deref().map(deserialize).transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SqliteAccountStorage;

    fn member_id(n: u8) -> MemberId {
        MemberId::new(vec![n; 4])
    }

    #[test]
    fn older_signer_record_without_proof_remains_readable() {
        let binding: AccountDeviceSignerBinding =
            deserialize(br#"{"marmot_identity":[1,1,1,1],"mls_signature_public_key":[9,8,7]}"#)
                .unwrap();
        assert_eq!(binding.marmot_identity, member_id(1));
        assert_eq!(binding.mls_signature_public_key, vec![9, 8, 7]);
        assert_eq!(binding.account_identity_proof, None);
    }

    #[test]
    fn account_device_signer_binding_round_trips() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let mut binding = AccountDeviceSignerBinding::new(member_id(1));
        binding.set_signature_public_key(cgka_traits::ED25519_SIGNATURE_SCHEME_ID, vec![9, 8, 7]);
        binding.set_account_identity_proof(cgka_traits::DEFAULT_CIPHERSUITE_ID, vec![1, 2, 3]);
        binding.set_signature_public_key(0x0904, vec![4; 1312]);
        binding.set_signature_public_key(0x0905, vec![5; 1952]);
        binding.set_signature_public_key(0x0906, vec![6; 2592]);
        binding.set_account_identity_proof(0x0020, vec![0x20; 64]);
        binding.set_account_identity_proof(0x0021, vec![0x21; 64]);
        binding.set_account_identity_proof(0x0022, vec![0x22; 64]);
        store.put_account_device_signer(&binding).unwrap();
        assert_eq!(
            store.account_device_signer(&member_id(1)).unwrap(),
            Some(binding)
        );
        assert_eq!(store.account_device_signer(&member_id(9)).unwrap(), None);
    }

    #[test]
    fn legacy_account_device_signer_row_deserializes_in_sqlite() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO cgka_account_device_signers (marmot_identity, record)
                 VALUES (?1, ?2)",
                params![
                    member_id(2).as_slice(),
                    br#"{"marmot_identity":[2,2,2,2],"mls_signature_public_key":[9,8,7],"account_identity_proof":[4,5,6]}"#.to_vec()
                ],
            )
            .unwrap();
        let loaded = store.account_device_signer(&member_id(2)).unwrap().unwrap();
        assert_eq!(
            loaded.signature_public_key(cgka_traits::ED25519_SIGNATURE_SCHEME_ID),
            Some(&[9, 8, 7][..])
        );
        assert_eq!(
            loaded.account_identity_proof(cgka_traits::DEFAULT_CIPHERSUITE_ID),
            Some(&[4, 5, 6][..])
        );
    }
}

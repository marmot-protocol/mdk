use super::labels::*;
use super::{SqliteOpenMlsStorage, SqliteOpenMlsStorageError};
use openmls_traits::storage::{CURRENT_VERSION, StorageProvider, traits};

macro_rules! group_entity {
    ($entity:ident, $label:ident, $write:ident, $read:ident, $delete:ident) => {
        fn $write<
            GroupId: traits::GroupId<CURRENT_VERSION>,
            $entity: traits::$entity<CURRENT_VERSION>,
        >(
            &self,
            group_id: &GroupId,
            value: &$entity,
        ) -> Result<(), Self::Error> {
            self.write_group_entity($label, group_id, value)
        }

        fn $read<
            GroupId: traits::GroupId<CURRENT_VERSION>,
            $entity: traits::$entity<CURRENT_VERSION>,
        >(
            &self,
            group_id: &GroupId,
        ) -> Result<Option<$entity>, Self::Error> {
            self.read_group_entity($label, group_id)
        }

        fn $delete<GroupId: traits::GroupId<CURRENT_VERSION>>(
            &self,
            group_id: &GroupId,
        ) -> Result<(), Self::Error> {
            self.delete_group_value($label, group_id)
        }
    };
}

impl StorageProvider<CURRENT_VERSION> for SqliteOpenMlsStorage {
    type Error = SqliteOpenMlsStorageError;

    group_entity!(
        MlsGroupJoinConfig,
        JOIN_CONFIG_LABEL,
        write_mls_join_config,
        mls_group_join_config,
        delete_group_config
    );
    group_entity!(TreeSync, TREE_LABEL, write_tree, tree, delete_tree);
    group_entity!(
        InterimTranscriptHash,
        INTERIM_TRANSCRIPT_HASH_LABEL,
        write_interim_transcript_hash,
        interim_transcript_hash,
        delete_interim_transcript_hash
    );
    group_entity!(
        GroupContext,
        GROUP_CONTEXT_LABEL,
        write_context,
        group_context,
        delete_context
    );
    group_entity!(
        ConfirmationTag,
        CONFIRMATION_TAG_LABEL,
        write_confirmation_tag,
        confirmation_tag,
        delete_confirmation_tag
    );
    group_entity!(
        MessageSecrets,
        MESSAGE_SECRETS_LABEL,
        write_message_secrets,
        message_secrets,
        delete_message_secrets
    );
    group_entity!(
        ResumptionPskStore,
        RESUMPTION_PSK_STORE_LABEL,
        write_resumption_psk_store,
        resumption_psk_store,
        delete_all_resumption_psk_secrets
    );
    group_entity!(
        LeafNodeIndex,
        OWN_LEAF_NODE_INDEX_LABEL,
        write_own_leaf_index,
        own_leaf_index,
        delete_own_leaf_index
    );
    group_entity!(
        GroupEpochSecrets,
        EPOCH_SECRETS_LABEL,
        write_group_epoch_secrets,
        group_epoch_secrets,
        delete_group_epoch_secrets
    );

    fn append_own_leaf_node<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        LeafNode: traits::LeafNode<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        leaf_node: &LeafNode,
    ) -> Result<(), Self::Error> {
        let group_key = Self::group_key(group_id)?;
        self.append_entity(
            OWN_LEAF_NODES_LABEL,
            group_key.clone(),
            Some(group_key),
            leaf_node,
        )
    }

    fn queue_proposal<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
        QueuedProposal: traits::QueuedProposal<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        proposal_ref: &ProposalRef,
        proposal: &QueuedProposal,
    ) -> Result<(), Self::Error> {
        let group_key = Self::group_key(group_id)?;
        let proposal_key = serde_json::to_vec(&(group_id, proposal_ref))?;
        self.connection.with_transaction(|| {
            self.write_entity(
                QUEUED_PROPOSAL_LABEL,
                proposal_key,
                Some(group_key.clone()),
                proposal,
            )?;
            self.append_entity(
                PROPOSAL_QUEUE_REFS_LABEL,
                group_key.clone(),
                Some(group_key),
                proposal_ref,
            )
        })
    }

    fn write_group_state<
        GroupState: traits::GroupState<CURRENT_VERSION>,
        GroupId: traits::GroupId<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        group_state: &GroupState,
    ) -> Result<(), Self::Error> {
        self.write_group_entity(GROUP_STATE_LABEL, group_id, group_state)
    }

    fn write_signature_key_pair<
        SignaturePublicKey: traits::SignaturePublicKey<CURRENT_VERSION>,
        SignatureKeyPair: traits::SignatureKeyPair<CURRENT_VERSION>,
    >(
        &self,
        public_key: &SignaturePublicKey,
        signature_key_pair: &SignatureKeyPair,
    ) -> Result<(), Self::Error> {
        self.write_entity(
            SIGNATURE_KEY_PAIR_LABEL,
            serde_json::to_vec(public_key)?,
            None,
            signature_key_pair,
        )
    }

    fn write_encryption_key_pair<
        EncryptionKey: traits::EncryptionKey<CURRENT_VERSION>,
        HpkeKeyPair: traits::HpkeKeyPair<CURRENT_VERSION>,
    >(
        &self,
        public_key: &EncryptionKey,
        key_pair: &HpkeKeyPair,
    ) -> Result<(), Self::Error> {
        self.write_entity(
            ENCRYPTION_KEY_PAIR_LABEL,
            serde_json::to_vec(public_key)?,
            None,
            key_pair,
        )
    }

    fn write_encryption_epoch_key_pairs<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        EpochKey: traits::EpochKey<CURRENT_VERSION>,
        HpkeKeyPair: traits::HpkeKeyPair<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
        leaf_index: u32,
        key_pairs: &[HpkeKeyPair],
    ) -> Result<(), Self::Error> {
        self.write_json(
            EPOCH_KEY_PAIRS_LABEL,
            epoch_key_pairs_id(group_id, epoch, leaf_index)?,
            Some(Self::group_key(group_id)?),
            key_pairs,
        )
    }

    fn write_key_package<
        HashReference: traits::HashReference<CURRENT_VERSION>,
        KeyPackage: traits::KeyPackage<CURRENT_VERSION>,
    >(
        &self,
        hash_ref: &HashReference,
        key_package: &KeyPackage,
    ) -> Result<(), Self::Error> {
        self.write_entity(
            KEY_PACKAGE_LABEL,
            serde_json::to_vec(hash_ref)?,
            None,
            key_package,
        )
    }

    fn write_psk<
        PskId: traits::PskId<CURRENT_VERSION>,
        PskBundle: traits::PskBundle<CURRENT_VERSION>,
    >(
        &self,
        psk_id: &PskId,
        psk: &PskBundle,
    ) -> Result<(), Self::Error> {
        self.write_entity(PSK_LABEL, serde_json::to_vec(psk_id)?, None, psk)
    }

    fn own_leaf_nodes<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        LeafNode: traits::LeafNode<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<LeafNode>, Self::Error> {
        self.read_list(OWN_LEAF_NODES_LABEL, Self::group_key(group_id)?)
    }

    fn queued_proposal_refs<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<ProposalRef>, Self::Error> {
        self.read_list(PROPOSAL_QUEUE_REFS_LABEL, Self::group_key(group_id)?)
    }

    fn queued_proposals<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
        QueuedProposal: traits::QueuedProposal<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<(ProposalRef, QueuedProposal)>, Self::Error> {
        let refs: Vec<ProposalRef> = match self
            .read_list(PROPOSAL_QUEUE_REFS_LABEL, Self::group_key(group_id)?)
        {
            Ok(refs) => refs,
            // The ref-list blob itself is present but undeserializable (truncated,
            // garbled, or a storage-format skew). This is the same cached-queue
            // corruption class as a dangling ref or a corrupt QueuedProposal entity:
            // recover by clearing the queue rather than bricking group load. Commits
            // after recovery start from the current MLS group state and require
            // proposals to be re-enqueued. Only deserialization failures are
            // recoverable here; operational SQLite/lock errors still propagate so a
            // transient backend fault is never mistaken for corruption.
            Err(err) if err.is_undecodable_value() => {
                self.recover_corrupt_proposal_queue(
                    group_id,
                    "clearing corrupted OpenMLS proposal queue after undeserializable proposal-queue ref list",
                )?;
                return Ok(Vec::new());
            }
            Err(e) => return Err(e),
        };
        let mut proposals = Vec::with_capacity(refs.len());
        for proposal_ref in refs {
            let key = serde_json::to_vec(&(group_id, &proposal_ref))?;
            match self.read_entity(QUEUED_PROPOSAL_LABEL, key) {
                Ok(Some(proposal)) => proposals.push((proposal_ref, proposal)),
                Ok(None) => {
                    // A ref without its entity (dangling reference) means the persisted
                    // queue is no longer authoritative. Recover by clearing the entire
                    // queue instead of loading a partial subset: commits after recovery
                    // start from the current MLS group state and require proposals to be
                    // re-enqueued. This keeps corrupted historical queue state from
                    // silently influencing a future commit while still allowing group
                    // load (issue #315).
                    self.recover_corrupt_proposal_queue(
                        group_id,
                        "clearing corrupted OpenMLS proposal queue after dangling proposal reference",
                    )?;
                    return Ok(Vec::new());
                }
                Err(err) if err.is_undecodable_value() => {
                    // The ref's entity row is present but its blob fails to
                    // deserialize (out-of-band corruption, a partial write, or a
                    // storage-format skew). Treat undeserializable queue contents as the
                    // same recoverable corruption as a dangling ref: a partial/garbled
                    // queue must not silently influence a future commit, and permanently
                    // bricking group load is the worse failure mode (issue #350). Only the
                    // deserialize error is recovered here; Sqlite/Lock errors are
                    // operational rather than corruption, so they still propagate.
                    self.recover_corrupt_proposal_queue(
                        group_id,
                        "clearing corrupted OpenMLS proposal queue after undeserializable queued proposal",
                    )?;
                    return Ok(Vec::new());
                }
                Err(err) => return Err(err),
            }
        }
        Ok(proposals)
    }

    fn group_state<
        GroupState: traits::GroupState<CURRENT_VERSION>,
        GroupId: traits::GroupId<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<GroupState>, Self::Error> {
        self.read_group_entity(GROUP_STATE_LABEL, group_id)
    }

    fn signature_key_pair<
        SignaturePublicKey: traits::SignaturePublicKey<CURRENT_VERSION>,
        SignatureKeyPair: traits::SignatureKeyPair<CURRENT_VERSION>,
    >(
        &self,
        public_key: &SignaturePublicKey,
    ) -> Result<Option<SignatureKeyPair>, Self::Error> {
        self.read_entity(SIGNATURE_KEY_PAIR_LABEL, serde_json::to_vec(public_key)?)
    }

    fn encryption_key_pair<
        HpkeKeyPair: traits::HpkeKeyPair<CURRENT_VERSION>,
        EncryptionKey: traits::EncryptionKey<CURRENT_VERSION>,
    >(
        &self,
        public_key: &EncryptionKey,
    ) -> Result<Option<HpkeKeyPair>, Self::Error> {
        self.read_entity(ENCRYPTION_KEY_PAIR_LABEL, serde_json::to_vec(public_key)?)
    }

    fn encryption_epoch_key_pairs<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        EpochKey: traits::EpochKey<CURRENT_VERSION>,
        HpkeKeyPair: traits::HpkeKeyPair<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
        leaf_index: u32,
    ) -> Result<Vec<HpkeKeyPair>, Self::Error> {
        // Prefer the unambiguous tuple key (#158). Fall back to the legacy
        // concatenated key so rows written before the key format was
        // disambiguated stay reachable after upgrade: the current epoch's HPKE
        // private key material must remain readable until OpenMLS next re-stores
        // it under the new key, otherwise an in-flight commit could fail to find
        // the keys needed to process it.
        if let Some(value) = self.read_json(
            EPOCH_KEY_PAIRS_LABEL,
            epoch_key_pairs_id(group_id, epoch, leaf_index)?,
        )? {
            return Ok(value);
        }
        self.read_json(
            EPOCH_KEY_PAIRS_LABEL,
            epoch_key_pairs_id_legacy(group_id, epoch, leaf_index)?,
        )
        .map(|value| value.unwrap_or_default())
    }

    fn key_package<
        KeyPackageRef: traits::HashReference<CURRENT_VERSION>,
        KeyPackage: traits::KeyPackage<CURRENT_VERSION>,
    >(
        &self,
        hash_ref: &KeyPackageRef,
    ) -> Result<Option<KeyPackage>, Self::Error> {
        self.read_entity(KEY_PACKAGE_LABEL, serde_json::to_vec(hash_ref)?)
    }

    fn psk<PskBundle: traits::PskBundle<CURRENT_VERSION>, PskId: traits::PskId<CURRENT_VERSION>>(
        &self,
        psk_id: &PskId,
    ) -> Result<Option<PskBundle>, Self::Error> {
        self.read_entity(PSK_LABEL, serde_json::to_vec(psk_id)?)
    }

    fn remove_proposal<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        proposal_ref: &ProposalRef,
    ) -> Result<(), Self::Error> {
        let group_key = Self::group_key(group_id)?;
        let proposal_key = serde_json::to_vec(&(group_id, proposal_ref))?;
        self.connection.with_transaction(|| {
            self.remove_entity(
                PROPOSAL_QUEUE_REFS_LABEL,
                group_key.clone(),
                Some(group_key.clone()),
                proposal_ref,
            )?;
            self.delete_value_in(QUEUED_PROPOSAL_LABEL, proposal_key, Some(&group_key))
        })
    }

    fn delete_own_leaf_nodes<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete_group_value(OWN_LEAF_NODES_LABEL, group_id)
    }

    fn delete_group_state<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete_group_value(GROUP_STATE_LABEL, group_id)
    }

    fn clear_proposal_queue<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete_group_labels(
            group_id,
            &[QUEUED_PROPOSAL_LABEL, PROPOSAL_QUEUE_REFS_LABEL],
        )
    }

    fn delete_signature_key_pair<
        SignaturePublicKey: traits::SignaturePublicKey<CURRENT_VERSION>,
    >(
        &self,
        public_key: &SignaturePublicKey,
    ) -> Result<(), Self::Error> {
        self.delete_value(SIGNATURE_KEY_PAIR_LABEL, serde_json::to_vec(public_key)?)
    }

    fn delete_encryption_key_pair<EncryptionKey: traits::EncryptionKey<CURRENT_VERSION>>(
        &self,
        public_key: &EncryptionKey,
    ) -> Result<(), Self::Error> {
        self.delete_value(ENCRYPTION_KEY_PAIR_LABEL, serde_json::to_vec(public_key)?)
    }

    fn delete_encryption_epoch_key_pairs<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        EpochKey: traits::EpochKey<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
        leaf_index: u32,
    ) -> Result<(), Self::Error> {
        let current_key = epoch_key_pairs_id(group_id, epoch, leaf_index)?;
        let legacy_key = epoch_key_pairs_id_legacy(group_id, epoch, leaf_index)?;
        let group_key = Self::group_key(group_id)?;
        // Delete both encodings atomically so a failure or crash between them
        // cannot leave a stale legacy-key row behind that a later read would
        // resurrect (see #158 read fallback).
        self.connection.with_transaction(|| {
            self.delete_value_in(EPOCH_KEY_PAIRS_LABEL, current_key, Some(&group_key))?;
            self.delete_value_in(EPOCH_KEY_PAIRS_LABEL, legacy_key, Some(&group_key))
        })
    }

    fn delete_key_package<KeyPackageRef: traits::HashReference<CURRENT_VERSION>>(
        &self,
        hash_ref: &KeyPackageRef,
    ) -> Result<(), Self::Error> {
        let key_json = serde_json::to_vec(hash_ref)?;
        let raw_ref = super::extract_raw_hash_ref_from_json(&key_json);
        self.connection.with_transaction(|| {
            self.delete_value(KEY_PACKAGE_LABEL, key_json)?;
            if let Some(raw_ref) = raw_ref {
                self.delete_value(WELCOME_WRAP_KEY_LABEL, raw_ref)?;
            }
            Ok(())
        })
    }

    fn delete_psk<PskKey: traits::PskId<CURRENT_VERSION>>(
        &self,
        psk_id: &PskKey,
    ) -> Result<(), Self::Error> {
        self.delete_value(PSK_LABEL, serde_json::to_vec(psk_id)?)
    }

    fn write_application_export_tree<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ApplicationExportTree: traits::ApplicationExportTree<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        application_export_tree: &ApplicationExportTree,
    ) -> Result<(), Self::Error> {
        self.write_group_entity(
            APPLICATION_EXPORT_TREE_LABEL,
            group_id,
            application_export_tree,
        )
    }

    fn application_export_tree<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ApplicationExportTree: traits::ApplicationExportTree<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<ApplicationExportTree>, Self::Error> {
        self.read_group_entity(APPLICATION_EXPORT_TREE_LABEL, group_id)
    }

    fn delete_application_export_tree<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ApplicationExportTree: traits::ApplicationExportTree<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete_group_value(APPLICATION_EXPORT_TREE_LABEL, group_id)
    }
}

impl SqliteOpenMlsStorage {
    /// Clear the entire OpenMLS proposal queue for `group_id` after detecting
    /// recoverable corruption (a dangling ref, or an undeserializable queued
    /// proposal or ref-list blob). Deletes `QUEUED_PROPOSAL_LABEL` and
    /// `PROPOSAL_QUEUE_REFS_LABEL` atomically via `delete_group_labels` so the
    /// queue cannot be left half-cleared, logs a privacy-safe warning, and lets
    /// the caller return an empty queue. Dropping a pending local proposal is
    /// safe; a later commit simply starts from the current MLS group state and
    /// requires proposals to be re-enqueued. Permitting a partial/garbled queue
    /// to load is not safe, so this trades unrecoverable group load failure for
    /// a clean, re-enqueueable empty queue.
    fn recover_corrupt_proposal_queue<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
        warning: &'static str,
    ) -> Result<(), SqliteOpenMlsStorageError> {
        tracing::warn!(
            target: "storage_sqlite::protocol::openmls_storage::provider",
            method = "queued_proposals",
            "{warning}"
        );
        self.delete_group_labels(
            group_id,
            &[QUEUED_PROPOSAL_LABEL, PROPOSAL_QUEUE_REFS_LABEL],
        )
    }
}

#[cfg(test)]
mod tests {
    use super::super::value_store::{VALUE_ENCODING_V2_PREFIX, VALUE_ENCODING_V3_PREFIX};
    use super::*;
    use crate::SqliteAccountStorage;
    use cgka_traits::peeler::LocalWelcomeWrapKey;
    use cgka_traits::transport::Timestamp;
    use openmls::prelude::KeyPackageRef;
    use openmls_traits::storage::{Entity, Key};
    use serde::{Deserialize, Serialize};

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct TestGroupId(Vec<u8>);

    impl Key<CURRENT_VERSION> for TestGroupId {}
    impl traits::GroupId<CURRENT_VERSION> for TestGroupId {}

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct TestProposalRef(Vec<u8>);

    impl Entity<CURRENT_VERSION> for TestProposalRef {}
    impl Key<CURRENT_VERSION> for TestProposalRef {}
    impl traits::ProposalRef<CURRENT_VERSION> for TestProposalRef {}

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct TestQueuedProposal(Vec<u8>);

    impl Entity<CURRENT_VERSION> for TestQueuedProposal {}
    impl traits::QueuedProposal<CURRENT_VERSION> for TestQueuedProposal {}

    // Serializes transparently to a bare JSON number, matching how the real
    // GroupEpoch encodes. This is the property that made undelimited
    // concatenation in epoch_key_pairs_id unsafe.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(transparent)]
    struct TestEpochKey(u64);

    impl Key<CURRENT_VERSION> for TestEpochKey {}
    impl traits::EpochKey<CURRENT_VERSION> for TestEpochKey {}

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct TestHpkeKeyPair(Vec<u8>);

    impl Entity<CURRENT_VERSION> for TestHpkeKeyPair {}
    impl traits::HpkeKeyPair<CURRENT_VERSION> for TestHpkeKeyPair {}

    // Regression test for #158: distinct (epoch, leaf_index) pairs whose
    // decimal digits realign — (epoch=3, leaf=45) and (epoch=34, leaf=5) —
    // must map to distinct storage keys. Under the old undelimited
    // concatenation ("3"+"45" == "34"+"5") the second write silently
    // clobbered the first via INSERT OR REPLACE, losing HPKE key material.
    #[test]
    fn epoch_key_pairs_no_collision_across_realigning_epoch_leaf_digits() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let mls = &store.openmls;
        let group_id = TestGroupId(vec![1, 2, 3, 4]);

        let pairs_a = vec![TestHpkeKeyPair(vec![0xAA])];
        let pairs_b = vec![TestHpkeKeyPair(vec![0xBB])];

        // (epoch=3, leaf_index=45)
        mls.write_encryption_epoch_key_pairs(&group_id, &TestEpochKey(3), 45, &pairs_a)
            .unwrap();
        // (epoch=34, leaf_index=5) — would collide under undelimited concat.
        mls.write_encryption_epoch_key_pairs(&group_id, &TestEpochKey(34), 5, &pairs_b)
            .unwrap();

        // Both rows must survive independently.
        let read_a: Vec<TestHpkeKeyPair> = mls
            .encryption_epoch_key_pairs(&group_id, &TestEpochKey(3), 45)
            .unwrap();
        let read_b: Vec<TestHpkeKeyPair> = mls
            .encryption_epoch_key_pairs(&group_id, &TestEpochKey(34), 5)
            .unwrap();
        assert_eq!(read_a, pairs_a, "(epoch=3, leaf=45) was overwritten");
        assert_eq!(read_b, pairs_b, "(epoch=34, leaf=5) was not stored");

        // Deleting one must not affect the other.
        mls.delete_encryption_epoch_key_pairs(&group_id, &TestEpochKey(3), 45)
            .unwrap();
        let after_delete_a: Vec<TestHpkeKeyPair> = mls
            .encryption_epoch_key_pairs(&group_id, &TestEpochKey(3), 45)
            .unwrap();
        let after_delete_b: Vec<TestHpkeKeyPair> = mls
            .encryption_epoch_key_pairs(&group_id, &TestEpochKey(34), 5)
            .unwrap();
        assert_eq!(after_delete_a, Vec::new(), "delete missed its own row");
        assert_eq!(
            after_delete_b, pairs_b,
            "delete of (3, 45) wrongly removed (34, 5)"
        );
    }

    // Upgrade-compatibility for #158: rows written before the key format was
    // disambiguated live under the legacy concatenated key. After upgrade,
    // encryption_epoch_key_pairs must still find them (read fallback) and
    // delete_encryption_epoch_key_pairs must remove them (dual delete), so a
    // group's current-epoch HPKE private key material is not stranded.
    #[test]
    fn epoch_key_pairs_reads_and_deletes_legacy_concatenated_key() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let mls = &store.openmls;
        let group_id = TestGroupId(vec![5, 6, 7, 8]);
        let epoch = TestEpochKey(7);
        let leaf_index = 2u32;
        let legacy_pairs = vec![TestHpkeKeyPair(vec![0xCC])];

        // Seed a row under the pre-#158 legacy key, mimicking on-disk state from
        // a build that predates the tuple-key fix.
        let legacy_key = b"[5,6,7,8]72".to_vec();
        mls.write_value(
            EPOCH_KEY_PAIRS_LABEL,
            legacy_key,
            Some(SqliteOpenMlsStorage::group_key(&group_id).unwrap()),
            serde_json::to_vec(&legacy_pairs).unwrap(),
        )
        .unwrap();

        // Read falls back to the legacy key when no tuple-key row exists.
        let read_legacy: Vec<TestHpkeKeyPair> = mls
            .encryption_epoch_key_pairs(&group_id, &epoch, leaf_index)
            .unwrap();
        assert_eq!(read_legacy, legacy_pairs, "legacy row was not read back");

        // A new tuple-key write takes precedence over the shadowed legacy row.
        let new_pairs = vec![TestHpkeKeyPair(vec![0xDD])];
        mls.write_encryption_epoch_key_pairs(&group_id, &epoch, leaf_index, &new_pairs)
            .unwrap();
        let read_after_write: Vec<TestHpkeKeyPair> = mls
            .encryption_epoch_key_pairs(&group_id, &epoch, leaf_index)
            .unwrap();
        assert_eq!(
            read_after_write, new_pairs,
            "tuple-key row must shadow the legacy row"
        );

        // Delete removes both encodings, so the shadowed legacy row cannot be
        // resurrected after the tuple-key row is gone.
        mls.delete_encryption_epoch_key_pairs(&group_id, &epoch, leaf_index)
            .unwrap();
        let read_after_delete: Vec<TestHpkeKeyPair> = mls
            .encryption_epoch_key_pairs(&group_id, &epoch, leaf_index)
            .unwrap();
        assert_eq!(
            read_after_delete,
            Vec::new(),
            "legacy row resurfaced after delete"
        );
    }

    #[test]
    fn queue_proposal_rolls_back_entity_when_ref_append_fails() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let mls = &store.openmls;
        let group_id = TestGroupId(vec![1, 2, 3, 4]);
        let proposal_ref = TestProposalRef(vec![0xAA]);
        let proposal = TestQueuedProposal(vec![0xCC]);
        let refs_label_hex = hex::encode_upper(PROPOSAL_QUEUE_REFS_LABEL.as_bytes());
        mls.lock()
            .unwrap()
            .execute_batch(&format!(
                "CREATE TRIGGER fail_proposal_ref_insert
                 BEFORE INSERT ON openmls_values
                 WHEN hex(NEW.label) = '{refs_label_hex}'
                 BEGIN
                    SELECT RAISE(ABORT, 'injected proposal-ref failure');
                 END;"
            ))
            .unwrap();

        let error = mls
            .queue_proposal(&group_id, &proposal_ref, &proposal)
            .expect_err("the injected ref failure must surface");
        assert!(
            error.to_string().contains("injected proposal-ref failure"),
            "{error}"
        );
        assert_eq!(
            label_row_count(mls, QUEUED_PROPOSAL_LABEL),
            0,
            "the proposal entity must roll back with the failed ref append"
        );
    }

    /// `clear_proposal_queue` deletes the queued proposals and their refs in
    /// one transaction (#148): when the refs delete fails, the proposals stay
    /// too, so a crash between the deletes cannot leave refs to missing
    /// entities.
    #[test]
    fn clear_proposal_queue_keeps_the_proposals_when_the_refs_delete_fails() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let mls = &store.openmls;
        let group_id = TestGroupId(vec![1, 2, 3, 4]);
        mls.queue_proposal(
            &group_id,
            &TestProposalRef(vec![0xAA]),
            &TestQueuedProposal(vec![0xCC]),
        )
        .unwrap();
        let refs_label_hex = hex::encode_upper(PROPOSAL_QUEUE_REFS_LABEL.as_bytes());
        mls.lock()
            .unwrap()
            .execute_batch(&format!(
                "CREATE TRIGGER fail_proposal_refs_delete
                 BEFORE DELETE ON openmls_values
                 WHEN hex(OLD.label) = '{refs_label_hex}'
                 BEGIN
                    SELECT RAISE(ABORT, 'injected proposal-refs delete failure');
                 END;"
            ))
            .unwrap();

        let error = mls
            .clear_proposal_queue::<TestGroupId, TestProposalRef>(&group_id)
            .expect_err("the injected refs delete failure must surface");
        assert!(
            error
                .to_string()
                .contains("injected proposal-refs delete failure"),
            "{error}"
        );
        assert_eq!(
            label_row_count(mls, QUEUED_PROPOSAL_LABEL),
            1,
            "the proposal delete must roll back with the failed refs delete"
        );
    }

    fn label_row_count(mls: &SqliteOpenMlsStorage, label: OpenMlsValueLabel) -> i64 {
        mls.lock()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM openmls_values WHERE label = ?1",
                rusqlite::params![label.as_bytes()],
                |row| row.get(0),
            )
            .unwrap()
    }

    fn queue_test_proposal(
        mls: &SqliteOpenMlsStorage,
        group_id: &TestGroupId,
        reference: u8,
        proposal: u8,
    ) -> TestProposalRef {
        let proposal_ref = TestProposalRef(vec![reference]);
        mls.queue_proposal(group_id, &proposal_ref, &TestQueuedProposal(vec![proposal]))
            .unwrap();
        proposal_ref
    }

    fn assert_queue_recovers(mls: &SqliteOpenMlsStorage, group_id: &TestGroupId) {
        assert_eq!(label_row_count(mls, QUEUED_PROPOSAL_LABEL), 1);
        let proposals: Vec<(TestProposalRef, TestQueuedProposal)> =
            mls.queued_proposals(group_id).unwrap();
        assert_eq!(proposals, Vec::new());

        let refs: Vec<TestProposalRef> = mls.queued_proposal_refs(group_id).unwrap();
        assert_eq!(refs, Vec::new());
        assert_eq!(label_row_count(mls, QUEUED_PROPOSAL_LABEL), 0);
    }

    fn assert_corrupt_ref_list_recovers(corrupt_blob: Vec<u8>) {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let mls = &store.openmls;
        let group_id = TestGroupId(vec![9, 8, 7, 6]);
        let valid_ref = queue_test_proposal(mls, &group_id, 0x11, 0x22);
        let group_key = SqliteOpenMlsStorage::group_key(&group_id).unwrap();
        mls.write_value(
            PROPOSAL_QUEUE_REFS_LABEL,
            group_key.clone(),
            Some(group_key),
            corrupt_blob,
        )
        .unwrap();
        assert_queue_recovers(mls, &group_id);
        let proposal_key = serde_json::to_vec(&(&group_id, &valid_ref)).unwrap();
        let entity: Option<TestQueuedProposal> = mls
            .read_entity(QUEUED_PROPOSAL_LABEL, proposal_key)
            .unwrap();
        assert_eq!(entity, None);
    }

    #[test]
    fn queued_proposals_recovers_from_dangling_refs_by_clearing_queue() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let mls = &store.openmls;
        let group_id = TestGroupId(vec![1, 2, 3, 4]);
        let dangling_ref = TestProposalRef(vec![0xBB]);
        queue_test_proposal(mls, &group_id, 0xAA, 0xCC);
        let group_key = SqliteOpenMlsStorage::group_key(&group_id).unwrap();
        mls.append_entity(
            PROPOSAL_QUEUE_REFS_LABEL,
            group_key.clone(),
            Some(group_key),
            &dangling_ref,
        )
        .unwrap();

        assert_queue_recovers(mls, &group_id);
    }

    fn corrupt_queued_proposal(blob: Vec<u8>) -> (SqliteAccountStorage, Vec<u8>) {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let mls = &store.openmls;
        let group_id = TestGroupId(vec![9, 8, 7, 6]);
        let corrupt_ref = queue_test_proposal(mls, &group_id, 0xDD, 0xEE);

        let group_key = SqliteOpenMlsStorage::group_key(&group_id).unwrap();
        let proposal_key = serde_json::to_vec(&(&group_id, &corrupt_ref)).unwrap();
        mls.write_value(
            QUEUED_PROPOSAL_LABEL,
            proposal_key.clone(),
            Some(group_key),
            blob,
        )
        .unwrap();

        // queued_proposals() must self-heal (clear the queue) instead of
        // propagating the deserialize error, which would otherwise brick group load.
        assert_queue_recovers(mls, &group_id);
        (store, proposal_key)
    }

    #[test]
    fn queued_proposals_recovers_from_undeserializable_blob_by_clearing_queue() {
        // Corrupt the QueuedProposal entity in place: overwrite its JSON blob with
        // bytes that cannot deserialize into a TestQueuedProposal. The ref stays
        // intact, so this is the "row present but undeserializable" case (#350),
        // distinct from the dangling-ref ("row missing") case (#315).
        corrupt_queued_proposal(b"not valid json for this entity".to_vec());
    }

    #[test]
    fn queued_proposals_recovers_from_corrupt_ref_list_blob_by_clearing_queue() {
        // Overwrite the ProposalQueueRefs row with bytes that are not valid JSON
        // for the persisted list shape (Vec<Vec<u8>>), simulating a truncated or
        // storage-format-skewed blob.
        assert_corrupt_ref_list_recovers(b"not-json".to_vec());
    }

    /// A row in the current v3 encoding whose body cannot decode. The two tests
    /// above write unprefixed bytes, which take the legacy serde_json path;
    /// queue rows are written in v3 today.
    fn corrupt_current_encoding_value() -> Vec<u8> {
        let mut bytes = VALUE_ENCODING_V3_PREFIX.to_vec();
        // blob_count = 0 followed by unassigned tag 0xff.
        bytes.extend_from_slice(&[0x00, 0xff]);
        bytes
    }

    fn corrupt_v2_encoding_value() -> Vec<u8> {
        let mut bytes = VALUE_ENCODING_V2_PREFIX.to_vec();
        // 0xc1 is the one marker MessagePack never assigns.
        bytes.push(0xc1);
        bytes
    }

    #[test]
    fn queued_proposals_recovers_from_undecodable_current_encoding_blob_by_clearing_queue() {
        for corrupt_blob in [
            corrupt_current_encoding_value(),
            corrupt_v2_encoding_value(),
        ] {
            let (store, proposal_key) = corrupt_queued_proposal(corrupt_blob);
            let mls = &store.openmls;
            let entity: Option<TestQueuedProposal> = mls
                .read_entity(QUEUED_PROPOSAL_LABEL, proposal_key)
                .unwrap();
            assert_eq!(entity, None);
        }
    }

    #[test]
    fn queued_proposals_recovers_from_undecodable_current_encoding_ref_list_by_clearing_queue() {
        assert_corrupt_ref_list_recovers(corrupt_current_encoding_value());
    }

    #[test]
    fn queued_proposals_propagates_operational_errors_without_clearing_queue() {
        // A value stored as TEXT fails the BLOB read with a SQLite error while
        // deletes still work, so a recovery arm that swallowed it would clear
        // the queue, and the row counts below would show it.
        for failing_label in [QUEUED_PROPOSAL_LABEL, PROPOSAL_QUEUE_REFS_LABEL] {
            let store = SqliteAccountStorage::in_memory().unwrap();
            let mls = &store.openmls;
            let group_id = TestGroupId(vec![9, 8, 7, 6]);

            queue_test_proposal(mls, &group_id, 0x11, 0x22);
            mls.lock()
                .unwrap()
                .execute(
                    "UPDATE openmls_values SET value = 'not a blob' WHERE label = ?1",
                    rusqlite::params![failing_label.as_bytes()],
                )
                .unwrap();

            let result: Result<Vec<(TestProposalRef, TestQueuedProposal)>, _> =
                mls.queued_proposals(&group_id);
            assert!(
                matches!(result, Err(SqliteOpenMlsStorageError::Sqlite(_))),
                "{result:?}"
            );

            for label in [QUEUED_PROPOSAL_LABEL, PROPOSAL_QUEUE_REFS_LABEL] {
                assert_eq!(
                    label_row_count(mls, label),
                    1,
                    "an operational read error cleared the queue"
                );
            }
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct TestKeyPackage(Vec<u8>);

    impl Entity<CURRENT_VERSION> for TestKeyPackage {}
    impl traits::KeyPackage<CURRENT_VERSION> for TestKeyPackage {}

    /// Newly written KeyPackage rows use binary v3 encoding (`0x00 0x03`),
    /// `stored_key_package_bundles` decodes them through the OpenMLS value
    /// codec, and deletion by storage key removes that bundle's private
    /// material and no other.
    #[test]
    fn key_package_bundles_use_v3_encoding_and_delete_by_storage_key() {
        use cgka_traits::storage::KeyPackageBundleStorage;

        let store = SqliteAccountStorage::in_memory().unwrap();
        let mls = &store.openmls;
        assert!(!store.has_stored_key_package_bundles().unwrap());
        let (kept, retired) = (key_package_ref(0x01), key_package_ref(0x02));
        mls.write_key_package(&kept, &TestKeyPackage(vec![7]))
            .unwrap();
        mls.write_key_package(&retired, &TestKeyPackage(vec![8]))
            .unwrap();
        assert!(store.has_stored_key_package_bundles().unwrap());

        // Pin that every newly written KeyPackage row on disk uses binary v3.
        let raw_values: Vec<Vec<u8>> = store
            .lock()
            .unwrap()
            .prepare("SELECT value FROM openmls_values WHERE label = ?1")
            .unwrap()
            .query_map([KEY_PACKAGE_LABEL.as_bytes()], |row| row.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(raw_values.len(), 2);
        assert!(
            raw_values
                .iter()
                .all(|raw| raw.starts_with(&VALUE_ENCODING_V3_PREFIX)),
            "new KeyPackage writes must use binary v3 encoding"
        );

        let bundles = store
            .stored_key_package_bundles::<TestKeyPackage>()
            .unwrap();
        let mut decoded = bundles
            .iter()
            .map(|bundle| {
                (
                    bundle.bundle.clone().unwrap(),
                    bundle.lookup_key_package_ref.clone(),
                )
            })
            .collect::<Vec<_>>();
        decoded.sort_by(|a, b| a.0.0.cmp(&b.0.0));
        assert_eq!(
            decoded,
            [
                (TestKeyPackage(vec![7]), Some(kept.as_slice().to_vec())),
                (TestKeyPackage(vec![8]), Some(retired.as_slice().to_vec())),
            ]
        );

        let retired_bundle = bundles
            .iter()
            .find(|bundle| bundle.bundle.as_ref() == Some(&TestKeyPackage(vec![8])))
            .unwrap();
        store
            .delete_stored_key_package_bundle(&retired_bundle.storage_key)
            .unwrap();
        assert_eq!(
            mls.key_package::<_, TestKeyPackage>(&retired).unwrap(),
            None
        );
        assert_eq!(
            mls.key_package::<_, TestKeyPackage>(&kept).unwrap(),
            Some(TestKeyPackage(vec![7]))
        );
    }

    /// Legacy JSON and v2 MessagePack KeyPackage rows coexist seamlessly with
    /// newly written binary v3 rows across encrypted-database reopen/restart,
    /// legacy storage keys are verified unless shadowed by a current-format
    /// row (valid or corrupt), and corrupt rows yield `bundle: None` while
    /// operational SQLite errors propagate as `Err`.
    #[test]
    fn key_package_bundles_decode_mixed_encodings_shadow_legacy_keys_and_isolate_corruption() {
        use cgka_traits::storage::KeyPackageBundleStorage;
        use tempfile::tempdir;

        let dir = tempdir().unwrap();
        let db_path = dir.path().join("kp-v3-migration.db");
        let db_key = crate::SqlCipherKey::raw([0x55; 32]);

        let ref_v3 = key_package_ref(0x11);
        let ref_json_current = key_package_ref(0x22);
        let ref_json_legacy_key = key_package_ref(0x33);
        let ref_v2 = key_package_ref(0x44);
        let ref_shadowed_valid = key_package_ref(0x55);
        let ref_shadowed_corrupt = key_package_ref(0x66);
        let ref_shadowed_wrong_label = key_package_ref(0x67);
        let ref_non_canonical_json_key = key_package_ref(0x77);

        let insert_raw = |store: &SqliteAccountStorage, storage_key: &[u8], value: &[u8]| {
            store
                .lock()
                .unwrap()
                .execute(
                    "INSERT OR REPLACE INTO openmls_values
                        (provider_version, label, storage_key, group_key, value)
                     VALUES (?1, ?2, ?3, NULL, ?4)",
                    rusqlite::params![
                        CURRENT_VERSION,
                        KEY_PACKAGE_LABEL.as_bytes(),
                        storage_key,
                        value
                    ],
                )
                .unwrap();
        };

        {
            let store = SqliteAccountStorage::open_encrypted(&db_path, &db_key).unwrap();
            // 1. Fresh v3 row via OpenMLS write_key_package.
            store
                .openmls
                .write_key_package(&ref_v3, &TestKeyPackage(vec![1]))
                .unwrap();

            // 2. Legacy JSON row under current storage key.
            let key_json_current = build_key(
                KEY_PACKAGE_LABEL.as_bytes(),
                &serde_json::to_vec(&ref_json_current).unwrap(),
            );
            insert_raw(
                &store,
                &key_json_current,
                &serde_json::to_vec(&TestKeyPackage(vec![2])).unwrap(),
            );

            // 3. Legacy JSON row under legacy concatenated storage key.
            let key_json_legacy = build_key_legacy(
                KEY_PACKAGE_LABEL.as_bytes(),
                &serde_json::to_vec(&ref_json_legacy_key).unwrap(),
            );
            insert_raw(
                &store,
                &key_json_legacy,
                &serde_json::to_vec(&TestKeyPackage(vec![3])).unwrap(),
            );

            // 4. Legacy v2 MessagePack row under current storage key.
            let key_v2 = build_key(
                KEY_PACKAGE_LABEL.as_bytes(),
                &serde_json::to_vec(&ref_v2).unwrap(),
            );
            let mut v2_bytes = VALUE_ENCODING_V2_PREFIX.to_vec();
            rmp_serde::encode::write(&mut v2_bytes, &TestKeyPackage(vec![4])).unwrap();
            insert_raw(&store, &key_v2, &v2_bytes);

            // 5. Shadowed legacy-key row: current key holds valid v3 row,
            //    legacy key holds an older JSON row for the same ref.
            store
                .openmls
                .write_key_package(&ref_shadowed_valid, &TestKeyPackage(vec![50]))
                .unwrap();
            let shadowed_legacy_key = build_key_legacy(
                KEY_PACKAGE_LABEL.as_bytes(),
                &serde_json::to_vec(&ref_shadowed_valid).unwrap(),
            );
            insert_raw(
                &store,
                &shadowed_legacy_key,
                &serde_json::to_vec(&TestKeyPackage(vec![5])).unwrap(),
            );

            // 6. Shadowed legacy-key row where the current key is CORRUPT:
            //    OpenMLS point lookup hits the corrupt current row and fails,
            //    so the legacy row must NOT claim `lookup_key_package_ref`.
            let shadowed_corrupt_current = build_key(
                KEY_PACKAGE_LABEL.as_bytes(),
                &serde_json::to_vec(&ref_shadowed_corrupt).unwrap(),
            );
            let shadowed_corrupt_legacy = build_key_legacy(
                KEY_PACKAGE_LABEL.as_bytes(),
                &serde_json::to_vec(&ref_shadowed_corrupt).unwrap(),
            );
            insert_raw(
                &store,
                &shadowed_corrupt_current,
                &corrupt_current_encoding_value(),
            );
            insert_raw(
                &store,
                &shadowed_corrupt_legacy,
                &serde_json::to_vec(&TestKeyPackage(vec![6])).unwrap(),
            );

            // 6b. Shadowed legacy-key row where the current key is occupied by
            //     a corrupt row carrying a DIFFERENT label: OpenMLS point lookup
            //     selects by `(provider_version, storage_key)` regardless of
            //     label and fails on the wrong-label row, so the legacy row must
            //     NOT claim `lookup_key_package_ref`.
            let shadowed_wrong_label_current = build_key(
                KEY_PACKAGE_LABEL.as_bytes(),
                &serde_json::to_vec(&ref_shadowed_wrong_label).unwrap(),
            );
            let shadowed_wrong_label_legacy = build_key_legacy(
                KEY_PACKAGE_LABEL.as_bytes(),
                &serde_json::to_vec(&ref_shadowed_wrong_label).unwrap(),
            );
            store
                .lock()
                .unwrap()
                .execute(
                    "INSERT OR REPLACE INTO openmls_values
                        (provider_version, label, storage_key, group_key, value)
                     VALUES (?1, ?2, ?3, NULL, ?4)",
                    rusqlite::params![
                        CURRENT_VERSION,
                        b"WrongLabel".as_slice(),
                        &shadowed_wrong_label_current,
                        &corrupt_current_encoding_value(),
                    ],
                )
                .unwrap();
            insert_raw(
                &store,
                &shadowed_wrong_label_legacy,
                &serde_json::to_vec(&TestKeyPackage(vec![67])).unwrap(),
            );

            // 7. Non-canonical JSON spacing in storage_key: OpenMLS serializes
            //    compact JSON and will never resolve this key.
            let mut spaced_key_json = b" ".to_vec();
            spaced_key_json
                .extend_from_slice(&serde_json::to_vec(&ref_non_canonical_json_key).unwrap());
            let non_canonical_key = build_key(KEY_PACKAGE_LABEL.as_bytes(), &spaced_key_json);
            insert_raw(
                &store,
                &non_canonical_key,
                &serde_json::to_vec(&TestKeyPackage(vec![7])).unwrap(),
            );

            // 8. Corrupt JSON and v2 rows under arbitrary keys.
            insert_raw(&store, b"corrupt-json-key", b"{not-json");
            insert_raw(&store, b"corrupt-v2-key", &corrupt_v2_encoding_value());

            store.close().unwrap();
        }

        // Reopen encrypted database and verify every row decodes and classifies
        // identically to OpenMLS point lookups.
        let reopened = SqliteAccountStorage::open_encrypted(&db_path, &db_key).unwrap();
        assert!(reopened.has_stored_key_package_bundles().unwrap());

        assert_eq!(
            reopened
                .openmls
                .key_package::<_, TestKeyPackage>(&ref_v3)
                .unwrap(),
            Some(TestKeyPackage(vec![1]))
        );
        assert_eq!(
            reopened
                .openmls
                .key_package::<_, TestKeyPackage>(&ref_json_current)
                .unwrap(),
            Some(TestKeyPackage(vec![2]))
        );
        assert_eq!(
            reopened
                .openmls
                .key_package::<_, TestKeyPackage>(&ref_json_legacy_key)
                .unwrap(),
            Some(TestKeyPackage(vec![3]))
        );
        assert_eq!(
            reopened
                .openmls
                .key_package::<_, TestKeyPackage>(&ref_v2)
                .unwrap(),
            Some(TestKeyPackage(vec![4]))
        );
        assert_eq!(
            reopened
                .openmls
                .key_package::<_, TestKeyPackage>(&ref_shadowed_valid)
                .unwrap(),
            Some(TestKeyPackage(vec![50]))
        );
        assert!(
            reopened
                .openmls
                .key_package::<_, TestKeyPackage>(&ref_shadowed_corrupt)
                .unwrap_err()
                .is_undecodable_value()
        );
        assert!(
            reopened
                .openmls
                .key_package::<_, TestKeyPackage>(&ref_shadowed_wrong_label)
                .unwrap_err()
                .is_undecodable_value()
        );
        assert_eq!(
            reopened
                .openmls
                .key_package::<_, TestKeyPackage>(&ref_non_canonical_json_key)
                .unwrap(),
            None
        );

        let bundles = reopened
            .stored_key_package_bundles::<TestKeyPackage>()
            .unwrap();
        assert_eq!(bundles.len(), 12);

        let find_by_val = |v: u8| {
            bundles
                .iter()
                .find(|row| row.bundle.as_ref() == Some(&TestKeyPackage(vec![v])))
                .expect("expected bundle")
        };
        assert_eq!(
            find_by_val(1).lookup_key_package_ref.as_deref(),
            Some(ref_v3.as_slice())
        );
        assert_eq!(
            find_by_val(2).lookup_key_package_ref.as_deref(),
            Some(ref_json_current.as_slice())
        );
        assert_eq!(
            find_by_val(3).lookup_key_package_ref.as_deref(),
            Some(ref_json_legacy_key.as_slice())
        );
        assert_eq!(
            find_by_val(4).lookup_key_package_ref.as_deref(),
            Some(ref_v2.as_slice())
        );
        assert_eq!(
            find_by_val(50).lookup_key_package_ref.as_deref(),
            Some(ref_shadowed_valid.as_slice())
        );
        assert_eq!(find_by_val(5).lookup_key_package_ref, None);
        assert_eq!(find_by_val(6).lookup_key_package_ref, None);
        assert_eq!(find_by_val(67).lookup_key_package_ref, None);
        assert_eq!(find_by_val(7).lookup_key_package_ref, None);

        let undecodable_count = bundles.iter().filter(|row| row.bundle.is_none()).count();
        assert_eq!(undecodable_count, 3);

        // An operational SQLite read failure (TEXT stored where BLOB is
        // expected) must propagate as Err rather than being treated as an
        // undecodable row.
        reopened
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO openmls_values
                    (provider_version, label, storage_key, group_key, value)
                 VALUES (?1, ?2, x'deadbeef', NULL, 'not-a-blob')",
                rusqlite::params![CURRENT_VERSION, KEY_PACKAGE_LABEL.as_bytes()],
            )
            .unwrap();
        assert!(
            reopened
                .stored_key_package_bundles::<TestKeyPackage>()
                .is_err()
        );
    }

    /// Regression for #3798: multi-statement deletes (`remove_proposal` and
    /// `delete_encryption_epoch_key_pairs`) must execute in one transaction so
    /// a failure on the second delete rolls back the first instead of leaving
    /// torn OpenMLS state.
    #[test]
    fn remove_proposal_and_epoch_key_pair_deletes_are_atomic() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let mls = &store.openmls;
        let group_id = TestGroupId(vec![9, 8, 7, 6]);
        let prop_ref = TestProposalRef(vec![0xaa, 0xbb]);
        let proposal = TestQueuedProposal(vec![0xcc, 0xdd]);
        mls.queue_proposal(&group_id, &prop_ref, &proposal).unwrap();

        // Abort deletion of the queued proposal body after the ref list update.
        store
            .lock()
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER fail_queued_proposal_delete
                 BEFORE DELETE ON openmls_values
                 WHEN OLD.label = CAST('QueuedProposal' AS BLOB)
                 BEGIN
                     SELECT RAISE(ABORT, 'inject_proposal_delete_fail');
                 END;",
            )
            .unwrap();
        let err = mls.remove_proposal(&group_id, &prop_ref).unwrap_err();
        assert!(
            err.to_string().contains("inject_proposal_delete_fail"),
            "{err:?}"
        );
        store
            .lock()
            .unwrap()
            .execute_batch("DROP TRIGGER fail_queued_proposal_delete;")
            .unwrap();

        let remaining: Vec<(TestProposalRef, TestQueuedProposal)> =
            mls.queued_proposals(&group_id).unwrap();
        assert_eq!(
            remaining,
            vec![(prop_ref, proposal)],
            "failed proposal delete must roll back the ref-list removal"
        );

        // Seed both tuple-key and legacy-key epoch key pairs, then abort the
        // second (legacy) delete and confirm the tuple-key row is rolled back.
        let epoch = TestEpochKey(11);
        let leaf_index = 3u32;
        let legacy_key = epoch_key_pairs_id_legacy(&group_id, &epoch, leaf_index).unwrap();
        let legacy_storage_key = build_key(EPOCH_KEY_PAIRS_LABEL.as_bytes(), &legacy_key);
        mls.write_value(
            EPOCH_KEY_PAIRS_LABEL,
            legacy_key,
            Some(SqliteOpenMlsStorage::group_key(&group_id).unwrap()),
            serde_json::to_vec(&vec![TestHpkeKeyPair(vec![0x11])]).unwrap(),
        )
        .unwrap();
        let current_pairs = vec![TestHpkeKeyPair(vec![0x22])];
        mls.write_encryption_epoch_key_pairs(&group_id, &epoch, leaf_index, &current_pairs)
            .unwrap();

        let legacy_hex = hex::encode(&legacy_storage_key);
        store
            .lock()
            .unwrap()
            .execute_batch(&format!(
                "CREATE TRIGGER fail_legacy_epoch_delete
                 BEFORE DELETE ON openmls_values
                 WHEN OLD.storage_key = X'{legacy_hex}'
                 BEGIN
                     SELECT RAISE(ABORT, 'inject_legacy_epoch_delete_fail');
                 END;"
            ))
            .unwrap();
        let err = mls
            .delete_encryption_epoch_key_pairs(&group_id, &epoch, leaf_index)
            .unwrap_err();
        assert!(
            err.to_string().contains("inject_legacy_epoch_delete_fail"),
            "{err:?}"
        );
        store
            .lock()
            .unwrap()
            .execute_batch("DROP TRIGGER fail_legacy_epoch_delete;")
            .unwrap();

        let current_key = epoch_key_pairs_id(&group_id, &epoch, leaf_index).unwrap();
        let current_storage_key = build_key(EPOCH_KEY_PAIRS_LABEL.as_bytes(), &current_key);
        let current_exists: i64 = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT count(*) FROM openmls_values WHERE storage_key = ?1",
                rusqlite::params![current_storage_key],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            current_exists, 1,
            "failed legacy epoch-key-pair delete must roll back the current-key delete"
        );
    }

    fn key_package_ref(byte: u8) -> KeyPackageRef {
        serde_json::from_value(serde_json::json!({ "value": { "vec": vec![byte; 32] } })).unwrap()
    }

    fn wrap_key(
        reference: &KeyPackageRef,
        pk: u8,
        sk: u8,
        created_at: u64,
        delivery_kind: u8,
    ) -> LocalWelcomeWrapKey {
        LocalWelcomeWrapKey {
            key_package_ref: reference.as_slice().to_vec(),
            kem_id: 0x647a,
            wrap_pk: vec![pk; 1216],
            wrap_sk: zeroize::Zeroizing::new(vec![sk; 64]),
            created_at: Timestamp(created_at),
            not_after: Some(Timestamp(1_800_000_000)),
            delivery_kind,
        }
    }

    fn stored_package_keys(
        store: &SqliteAccountStorage,
        reference: &KeyPackageRef,
    ) -> (String, String) {
        let bundle = build_key(
            KEY_PACKAGE_LABEL.as_bytes(),
            &serde_json::to_vec(reference).unwrap(),
        );
        let wrap = build_key(WELCOME_WRAP_KEY_LABEL.as_bytes(), reference.as_slice());
        let conn = store.lock().unwrap();
        for key in [&bundle, &wrap] {
            let count: i64 = conn
                .query_row(
                    "SELECT count(*) FROM openmls_values WHERE storage_key = ?1",
                    [key],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(count, 1);
        }
        (hex::encode(bundle), hex::encode(wrap))
    }

    #[test]
    fn welcome_wrap_key_persists_across_reopen_and_deletes_atomically_with_key_package() {
        use cgka_traits::peeler::WelcomeWrapKeySource;
        use cgka_traits::storage::KeyPackageBundleStorage;
        use tempfile::tempdir;

        let dir = tempdir().unwrap();
        let db_path = dir.path().join("wrap-key.db");
        let db_key = crate::SqlCipherKey::raw([0x42; 32]);
        let kp_ref_a = key_package_ref(0xAA);
        let kp_ref_b = key_package_ref(0xBB);
        let key_a = wrap_key(&kp_ref_a, 0x01, 0x02, 1_700_000_001, 1);
        let key_b = wrap_key(&kp_ref_b, 0x03, 0x04, 1_700_000_002, 1);

        {
            let store = SqliteAccountStorage::open_encrypted(&db_path, &db_key).unwrap();
            for (reference, value) in [(&kp_ref_a, 0x10), (&kp_ref_b, 0x20)] {
                store
                    .openmls
                    .write_key_package(reference, &TestKeyPackage(vec![value]))
                    .unwrap();
            }
            store.put_welcome_wrap_key(&key_a).unwrap();
            store.put_welcome_wrap_key(&key_b).unwrap();

            // `stored_key_package_bundles()` only returns KEY_PACKAGE_LABEL rows.
            assert_eq!(
                store
                    .stored_key_package_bundles::<TestKeyPackage>()
                    .unwrap()
                    .len(),
                2
            );
            assert_eq!(store.list_welcome_wrap_keys().unwrap().len(), 2);
            assert_eq!(store.local_welcome_wrap_keys().unwrap().len(), 2);
            store.close().unwrap();
        }

        // Reopen and verify persistence + companion deletion on both OpenMLS
        // `delete_key_package` and `delete_stored_key_package_bundle`.
        let reopened = SqliteAccountStorage::open_encrypted(&db_path, &db_key).unwrap();
        let lookup =
            |reference: &KeyPackageRef| reopened.welcome_wrap_key(reference.as_slice()).unwrap();
        assert_eq!(
            lookup(&kp_ref_a).expect("wrap key A persisted across reopen"),
            key_a
        );
        assert_eq!(
            lookup(&kp_ref_b).expect("wrap key B persisted across reopen"),
            key_b
        );

        let reject_wrap_delete = |reference: &KeyPackageRef| {
            let (bundle, wrap) = stored_package_keys(&reopened, reference);
            reopened
                .lock()
                .unwrap()
                .execute_batch(&format!(
                    "CREATE TEMP TRIGGER fail_wrap_delete BEFORE DELETE ON openmls_values
                     WHEN OLD.storage_key = X'{wrap}'
                     BEGIN
                         SELECT RAISE(ABORT, 'bundle still present')
                         WHERE EXISTS (SELECT 1 FROM openmls_values WHERE storage_key = X'{bundle}');
                         SELECT RAISE(ABORT, 'injected wrap delete failure');
                     END;"
                ))
                .unwrap()
        };
        let allow_wrap_delete = || {
            reopened
                .lock()
                .unwrap()
                .execute_batch("DROP TRIGGER fail_wrap_delete")
                .unwrap()
        };
        let bundle = |reference: &KeyPackageRef| {
            reopened
                .openmls
                .key_package::<_, TestKeyPackage>(reference)
                .unwrap()
        };

        // Path 1: OpenMLS consumes/deletes kp_ref_a -> wrap key A deleted atomically.
        reject_wrap_delete(&kp_ref_a);
        let err = reopened.openmls.delete_key_package(&kp_ref_a).unwrap_err();
        assert!(
            matches!(&err, SqliteOpenMlsStorageError::Sqlite(e) if e.to_string() == "injected wrap delete failure"),
            "{err:?}"
        );
        assert_eq!(bundle(&kp_ref_a), Some(TestKeyPackage(vec![0x10])));
        assert_eq!(lookup(&kp_ref_a).unwrap(), key_a);
        allow_wrap_delete();
        reopened.openmls.delete_key_package(&kp_ref_a).unwrap();
        assert_eq!(bundle(&kp_ref_a), None);
        assert!(
            lookup(&kp_ref_a).is_none(),
            "OpenMLS delete_key_package must atomically remove companion wrap_sk"
        );
        assert!(
            lookup(&kp_ref_b).is_some(),
            "unrelated wrap_sk must stay intact"
        );

        // Path 2: Bundle pruning deletes kp_ref_b by storage_key -> wrap key B deleted atomically.
        let bundles = reopened
            .stored_key_package_bundles::<TestKeyPackage>()
            .unwrap();
        assert_eq!(bundles.len(), 1);
        reject_wrap_delete(&kp_ref_b);
        let err = reopened
            .delete_stored_key_package_bundle(&bundles[0].storage_key)
            .unwrap_err();
        assert!(
            matches!(&err, cgka_traits::storage::StorageError::Backend(detail) if detail == "injected wrap delete failure"),
            "{err:?}"
        );
        assert_eq!(bundle(&kp_ref_b), Some(TestKeyPackage(vec![0x20])));
        assert_eq!(lookup(&kp_ref_b).unwrap(), key_b);
        allow_wrap_delete();
        reopened
            .delete_stored_key_package_bundle(&bundles[0].storage_key)
            .unwrap();
        assert!(
            reopened
                .stored_key_package_bundles::<TestKeyPackage>()
                .unwrap()
                .is_empty()
        );
        assert!(!reopened.has_stored_key_package_bundles().unwrap());
        assert!(
            lookup(&kp_ref_b).is_none(),
            "delete_stored_key_package_bundle must atomically remove companion wrap_sk"
        );
        assert!(reopened.list_welcome_wrap_keys().unwrap().is_empty());
    }

    #[test]
    fn forget_group_local_atomically_deletes_reinit_offers_bundles_and_wrap_keys_for_group_only() {
        use crate::base::test_support::sample_group;
        use cgka_traits::GroupId;
        use cgka_traits::peeler::{
            PQ_WELCOME_DELIVERY_KIND_PUBLISHED, PQ_WELCOME_DELIVERY_KIND_REINIT,
        };
        use cgka_traits::storage::{
            GroupStorage as _, IssuedPrivateKeyPackage, KeyPackageBundleStorage as _,
            PrivateKeyPackageKind, PrivateKeyPackageStorage as _, StorageProvider as _,
        };

        let store = SqliteAccountStorage::in_memory().unwrap();
        let gid_a = GroupId::new(vec![0xa1; 16]);
        let gid_b = GroupId::new(vec![0xb2; 16]);
        store.put_group(&sample_group(gid_a.clone(), 1, 2)).unwrap();
        store.put_group(&sample_group(gid_b.clone(), 1, 2)).unwrap();

        let ref_a = key_package_ref(0xAA);
        let ref_b = key_package_ref(0xBB);
        let ref_sibling = key_package_ref(0xCC);
        let ref_published = key_package_ref(0xDD);

        for (kp_ref, val) in [
            (&ref_a, 0x10_u8),
            (&ref_b, 0x20_u8),
            (&ref_sibling, 0x30_u8),
            (&ref_published, 0x40_u8),
        ] {
            store
                .openmls
                .write_key_package(kp_ref, &TestKeyPackage(vec![val]))
                .unwrap();
        }
        for (reference, pk, sk, at, kind) in [
            (
                &ref_a,
                0x01,
                0x11,
                1_700_000_001,
                PQ_WELCOME_DELIVERY_KIND_REINIT,
            ),
            (
                &ref_b,
                0x02,
                0x22,
                1_700_000_002,
                PQ_WELCOME_DELIVERY_KIND_REINIT,
            ),
            (
                &ref_published,
                0x03,
                0x33,
                1_700_000_003,
                PQ_WELCOME_DELIVERY_KIND_PUBLISHED,
            ),
        ] {
            store
                .put_welcome_wrap_key(&wrap_key(reference, pk, sk, at, kind))
                .unwrap();
        }

        let offer = |old_group_id, signature_byte| PrivateKeyPackageKind::ReInitOffer {
            old_group_id,
            old_leaf_index: 1,
            old_leaf_signature_key: vec![signature_byte; 32],
            target_ciphersuite: 0x0020,
            answered_request_ids: vec![],
        };
        for (reference, kind) in [
            (&ref_a, offer(gid_a.clone(), 0x51)),
            (&ref_b, offer(gid_b, 0x52)),
            (&ref_sibling, PrivateKeyPackageKind::Sibling),
        ] {
            store
                .put_issued_private_key_package(&IssuedPrivateKeyPackage {
                    key_package_ref: reference.as_slice().to_vec(),
                    recipient_slot: [7; 32],
                    not_before: 10,
                    not_after: 1_800_000_000,
                    key_package: vec![1, 2, 3],
                    issued_at: 100,
                    hand_off_queued: false,
                    counted: true,
                    request_id: None,
                    kind,
                })
                .unwrap();
        }

        let issued = |reference: &KeyPackageRef| {
            store
                .issued_private_key_package(reference.as_slice())
                .unwrap()
        };
        let wrap =
            |reference: &KeyPackageRef| store.welcome_wrap_key(reference.as_slice()).unwrap();
        let bundle = |reference: &KeyPackageRef| -> Option<TestKeyPackage> {
            store.mls_storage().key_package(reference).unwrap()
        };
        let original_offer = issued(&ref_a).unwrap();
        let original_wrap = wrap(&ref_a).unwrap();
        let forget = || store.forget_group_local(&gid_a, Timestamp(1_700_000_050));
        let (bundle_key, wrap_key) = stored_package_keys(&store, &ref_a);
        let group = hex::encode(gid_a.as_slice());
        let offer_ref = hex::encode(ref_a.as_slice());
        store
            .lock()
            .unwrap()
            .execute_batch(&format!(
                "CREATE TEMP TRIGGER fail_offer_delete BEFORE DELETE ON cgka_private_key_packages
                 WHEN OLD.key_package_ref = X'{offer_ref}'
                 BEGIN
                     SELECT RAISE(ABORT, 'group still present')
                     WHERE EXISTS (SELECT 1 FROM cgka_groups WHERE id = X'{group}');
                     SELECT RAISE(ABORT, 'missing forget marker')
                     WHERE NOT EXISTS (SELECT 1 FROM locally_forgotten_groups
                                       WHERE group_id = X'{group}' AND awaiting_welcome = 1);
                     SELECT RAISE(ABORT, 'bundle or wrap still present')
                     WHERE EXISTS (SELECT 1 FROM openmls_values
                                   WHERE storage_key IN (X'{bundle_key}', X'{wrap_key}'));
                     SELECT RAISE(ABORT, 'injected offer delete failure');
                 END;"
            ))
            .unwrap();
        let err = forget().unwrap_err();
        assert!(
            matches!(&err, cgka_traits::storage::StorageError::Backend(detail) if detail == "injected offer delete failure"),
            "{err:?}"
        );
        assert_eq!(
            store.get_group(&gid_a).unwrap(),
            sample_group(gid_a.clone(), 1, 2)
        );
        assert!(!store.is_group_forgotten(&gid_a).unwrap());
        assert_eq!(issued(&ref_a).unwrap(), original_offer);
        assert_eq!(wrap(&ref_a).unwrap(), original_wrap);
        assert_eq!(bundle(&ref_a), Some(TestKeyPackage(vec![0x10])));

        store
            .lock()
            .unwrap()
            .execute_batch("DROP TRIGGER fail_offer_delete")
            .unwrap();
        assert!(forget().unwrap());
        assert!(store.is_group_forgotten(&gid_a).unwrap());
        assert!(matches!(
            store.get_group(&gid_a),
            Err(cgka_traits::storage::StorageError::NotFound)
        ));
        assert!(issued(&ref_a).is_none());
        assert!(wrap(&ref_a).is_none());
        assert!(bundle(&ref_a).is_none());

        assert!(issued(&ref_b).is_some());
        assert!(wrap(&ref_b).is_some());
        assert!(bundle(&ref_b).is_some());

        assert!(issued(&ref_sibling).is_some());
        assert!(bundle(&ref_sibling).is_some());
        assert!(wrap(&ref_published).is_some());
        assert_eq!(store.list_welcome_wrap_keys().unwrap().len(), 2);
        assert_eq!(
            store
                .stored_key_package_bundles::<TestKeyPackage>()
                .unwrap()
                .len(),
            3
        );
    }
}

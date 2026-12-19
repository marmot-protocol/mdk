use super::labels::*;
use super::{SqliteOpenMlsStorage, SqliteOpenMlsStorageError};
use openmls_traits::storage::{CURRENT_VERSION, StorageProvider, traits};

impl StorageProvider<CURRENT_VERSION> for SqliteOpenMlsStorage {
    type Error = SqliteOpenMlsStorageError;

    fn write_mls_join_config<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        MlsGroupJoinConfig: traits::MlsGroupJoinConfig<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        config: &MlsGroupJoinConfig,
    ) -> Result<(), Self::Error> {
        self.write_group_entity(JOIN_CONFIG_LABEL, group_id, config)
    }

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

    fn write_tree<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        TreeSync: traits::TreeSync<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        tree: &TreeSync,
    ) -> Result<(), Self::Error> {
        self.write_group_entity(TREE_LABEL, group_id, tree)
    }

    fn write_interim_transcript_hash<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        InterimTranscriptHash: traits::InterimTranscriptHash<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        interim_transcript_hash: &InterimTranscriptHash,
    ) -> Result<(), Self::Error> {
        self.write_group_entity(
            INTERIM_TRANSCRIPT_HASH_LABEL,
            group_id,
            interim_transcript_hash,
        )
    }

    fn write_context<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        GroupContext: traits::GroupContext<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        group_context: &GroupContext,
    ) -> Result<(), Self::Error> {
        self.write_group_entity(GROUP_CONTEXT_LABEL, group_id, group_context)
    }

    fn write_confirmation_tag<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ConfirmationTag: traits::ConfirmationTag<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        confirmation_tag: &ConfirmationTag,
    ) -> Result<(), Self::Error> {
        self.write_group_entity(CONFIRMATION_TAG_LABEL, group_id, confirmation_tag)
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

    fn write_message_secrets<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        MessageSecrets: traits::MessageSecrets<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        message_secrets: &MessageSecrets,
    ) -> Result<(), Self::Error> {
        self.write_group_entity(MESSAGE_SECRETS_LABEL, group_id, message_secrets)
    }

    fn write_resumption_psk_store<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ResumptionPskStore: traits::ResumptionPskStore<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        resumption_psk_store: &ResumptionPskStore,
    ) -> Result<(), Self::Error> {
        self.write_group_entity(RESUMPTION_PSK_STORE_LABEL, group_id, resumption_psk_store)
    }

    fn write_own_leaf_index<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        LeafNodeIndex: traits::LeafNodeIndex<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        own_leaf_index: &LeafNodeIndex,
    ) -> Result<(), Self::Error> {
        self.write_group_entity(OWN_LEAF_NODE_INDEX_LABEL, group_id, own_leaf_index)
    }

    fn write_group_epoch_secrets<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        GroupEpochSecrets: traits::GroupEpochSecrets<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        group_epoch_secrets: &GroupEpochSecrets,
    ) -> Result<(), Self::Error> {
        self.write_group_entity(EPOCH_SECRETS_LABEL, group_id, group_epoch_secrets)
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

    fn mls_group_join_config<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        MlsGroupJoinConfig: traits::MlsGroupJoinConfig<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<MlsGroupJoinConfig>, Self::Error> {
        self.read_group_entity(JOIN_CONFIG_LABEL, group_id)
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

    fn tree<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        TreeSync: traits::TreeSync<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<TreeSync>, Self::Error> {
        self.read_group_entity(TREE_LABEL, group_id)
    }

    fn group_context<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        GroupContext: traits::GroupContext<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<GroupContext>, Self::Error> {
        self.read_group_entity(GROUP_CONTEXT_LABEL, group_id)
    }

    fn interim_transcript_hash<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        InterimTranscriptHash: traits::InterimTranscriptHash<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<InterimTranscriptHash>, Self::Error> {
        self.read_group_entity(INTERIM_TRANSCRIPT_HASH_LABEL, group_id)
    }

    fn confirmation_tag<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ConfirmationTag: traits::ConfirmationTag<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<ConfirmationTag>, Self::Error> {
        self.read_group_entity(CONFIRMATION_TAG_LABEL, group_id)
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

    fn message_secrets<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        MessageSecrets: traits::MessageSecrets<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<MessageSecrets>, Self::Error> {
        self.read_group_entity(MESSAGE_SECRETS_LABEL, group_id)
    }

    fn resumption_psk_store<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ResumptionPskStore: traits::ResumptionPskStore<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<ResumptionPskStore>, Self::Error> {
        self.read_group_entity(RESUMPTION_PSK_STORE_LABEL, group_id)
    }

    fn own_leaf_index<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        LeafNodeIndex: traits::LeafNodeIndex<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<LeafNodeIndex>, Self::Error> {
        self.read_group_entity(OWN_LEAF_NODE_INDEX_LABEL, group_id)
    }

    fn group_epoch_secrets<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        GroupEpochSecrets: traits::GroupEpochSecrets<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<GroupEpochSecrets>, Self::Error> {
        self.read_group_entity(EPOCH_SECRETS_LABEL, group_id)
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

    fn delete_group_config<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete_group_value(JOIN_CONFIG_LABEL, group_id)
    }

    fn delete_tree<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete_group_value(TREE_LABEL, group_id)
    }

    fn delete_confirmation_tag<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete_group_value(CONFIRMATION_TAG_LABEL, group_id)
    }

    fn delete_group_state<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete_group_value(GROUP_STATE_LABEL, group_id)
    }

    fn delete_context<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete_group_value(GROUP_CONTEXT_LABEL, group_id)
    }

    fn delete_interim_transcript_hash<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete_group_value(INTERIM_TRANSCRIPT_HASH_LABEL, group_id)
    }

    fn delete_message_secrets<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete_group_value(MESSAGE_SECRETS_LABEL, group_id)
    }

    fn delete_all_resumption_psk_secrets<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete_group_value(RESUMPTION_PSK_STORE_LABEL, group_id)
    }

    fn delete_own_leaf_index<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete_group_value(OWN_LEAF_NODE_INDEX_LABEL, group_id)
    }

    fn delete_group_epoch_secrets<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete_group_value(EPOCH_SECRETS_LABEL, group_id)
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
            self.delete_value(KEY_PACKAGE_LABEL, key_json.clone())?;
            if let Some(raw_ref) = raw_ref.clone() {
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
        let legacy_key = epoch_key_pairs_id_legacy(&group_id, &epoch, leaf_index).unwrap();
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

    #[test]
    fn queued_proposals_recovers_from_dangling_refs_by_clearing_queue() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let mls = &store.openmls;
        let group_id = TestGroupId(vec![1, 2, 3, 4]);
        let valid_ref = TestProposalRef(vec![0xAA]);
        let dangling_ref = TestProposalRef(vec![0xBB]);
        let valid_proposal = TestQueuedProposal(vec![0xCC]);

        mls.queue_proposal(&group_id, &valid_ref, &valid_proposal)
            .unwrap();
        let group_key = SqliteOpenMlsStorage::group_key(&group_id).unwrap();
        mls.append_entity(
            PROPOSAL_QUEUE_REFS_LABEL,
            group_key.clone(),
            Some(group_key),
            &dangling_ref,
        )
        .unwrap();

        let proposals: Vec<(TestProposalRef, TestQueuedProposal)> =
            mls.queued_proposals(&group_id).unwrap();
        assert_eq!(proposals, Vec::new());

        let refs: Vec<TestProposalRef> = mls.queued_proposal_refs(&group_id).unwrap();
        assert_eq!(refs, Vec::new());
    }

    #[test]
    fn queued_proposals_recovers_from_undeserializable_blob_by_clearing_queue() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let mls = &store.openmls;
        let group_id = TestGroupId(vec![9, 8, 7, 6]);
        let corrupt_ref = TestProposalRef(vec![0xDD]);
        let proposal = TestQueuedProposal(vec![0xEE]);

        // Enqueue a normal proposal so both the ref list and the entity row exist.
        mls.queue_proposal(&group_id, &corrupt_ref, &proposal)
            .unwrap();

        // Corrupt the QueuedProposal entity in place: overwrite its JSON blob with
        // bytes that cannot deserialize into a TestQueuedProposal. The ref stays
        // intact, so this is the "row present but undeserializable" case (#350),
        // distinct from the dangling-ref ("row missing") case (#315).
        let group_key = SqliteOpenMlsStorage::group_key(&group_id).unwrap();
        let proposal_key = serde_json::to_vec(&(&group_id, &corrupt_ref)).unwrap();
        mls.write_value(
            QUEUED_PROPOSAL_LABEL,
            proposal_key,
            Some(group_key),
            b"not valid json for this entity".to_vec(),
        )
        .unwrap();

        // queued_proposals() must self-heal (clear the queue) instead of
        // propagating the deserialize error, which would otherwise brick group load.
        let proposals: Vec<(TestProposalRef, TestQueuedProposal)> =
            mls.queued_proposals(&group_id).unwrap();
        assert_eq!(proposals, Vec::new());

        // Both labels are cleared, so a subsequent load starts from a clean queue.
        let refs: Vec<TestProposalRef> = mls.queued_proposal_refs(&group_id).unwrap();
        assert_eq!(refs, Vec::new());
    }

    #[test]
    fn queued_proposals_recovers_from_corrupt_ref_list_blob_by_clearing_queue() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let mls = &store.openmls;
        let group_id = TestGroupId(vec![9, 8, 7, 6]);
        let valid_ref = TestProposalRef(vec![0x11]);
        let valid_proposal = TestQueuedProposal(vec![0x22]);

        // Persist a real queued proposal so both the ref-list row and the
        // QueuedProposal entity row exist for this group.
        mls.queue_proposal(&group_id, &valid_ref, &valid_proposal)
            .unwrap();

        // Overwrite the ProposalQueueRefs row with bytes that are not valid JSON
        // for the persisted list shape (Vec<Vec<u8>>), simulating a truncated or
        // storage-format-skewed blob.
        let group_key = SqliteOpenMlsStorage::group_key(&group_id).unwrap();
        mls.write_value(
            PROPOSAL_QUEUE_REFS_LABEL,
            group_key.clone(),
            Some(group_key),
            b"not-json".to_vec(),
        )
        .unwrap();

        // The corrupt ref-list blob would otherwise surface as a serde error;
        // queued_proposals must recover by clearing the queue instead.
        let proposals: Vec<(TestProposalRef, TestQueuedProposal)> =
            mls.queued_proposals(&group_id).unwrap();
        assert_eq!(proposals, Vec::new());

        // Both the ref list and the queued-proposal entity must be gone.
        let refs: Vec<TestProposalRef> = mls.queued_proposal_refs(&group_id).unwrap();
        assert_eq!(refs, Vec::new());

        let proposal_key = serde_json::to_vec(&(&group_id, &valid_ref)).unwrap();
        let entity: Option<TestQueuedProposal> = mls
            .read_entity(QUEUED_PROPOSAL_LABEL, proposal_key)
            .unwrap();
        assert_eq!(entity, None);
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
            let store = SqliteAccountStorage::in_memory().unwrap();
            let mls = &store.openmls;
            let group_id = TestGroupId(vec![9, 8, 7, 6]);
            let corrupt_ref = TestProposalRef(vec![0xDD]);
            let proposal = TestQueuedProposal(vec![0xEE]);

            mls.queue_proposal(&group_id, &corrupt_ref, &proposal)
                .unwrap();

            let group_key = SqliteOpenMlsStorage::group_key(&group_id).unwrap();
            let proposal_key = serde_json::to_vec(&(&group_id, &corrupt_ref)).unwrap();
            mls.write_value(
                QUEUED_PROPOSAL_LABEL,
                proposal_key.clone(),
                Some(group_key),
                corrupt_blob,
            )
            .unwrap();

            let proposals: Vec<(TestProposalRef, TestQueuedProposal)> =
                mls.queued_proposals(&group_id).unwrap();
            assert_eq!(proposals, Vec::new());

            let refs: Vec<TestProposalRef> = mls.queued_proposal_refs(&group_id).unwrap();
            assert_eq!(refs, Vec::new());
            let entity: Option<TestQueuedProposal> = mls
                .read_entity(QUEUED_PROPOSAL_LABEL, proposal_key)
                .unwrap();
            assert_eq!(entity, None);
        }
    }

    #[test]
    fn queued_proposals_recovers_from_undecodable_current_encoding_ref_list_by_clearing_queue() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let mls = &store.openmls;
        let group_id = TestGroupId(vec![9, 8, 7, 6]);
        let valid_ref = TestProposalRef(vec![0x11]);
        let valid_proposal = TestQueuedProposal(vec![0x22]);

        mls.queue_proposal(&group_id, &valid_ref, &valid_proposal)
            .unwrap();

        let group_key = SqliteOpenMlsStorage::group_key(&group_id).unwrap();
        mls.write_value(
            PROPOSAL_QUEUE_REFS_LABEL,
            group_key.clone(),
            Some(group_key),
            corrupt_current_encoding_value(),
        )
        .unwrap();

        let proposals: Vec<(TestProposalRef, TestQueuedProposal)> =
            mls.queued_proposals(&group_id).unwrap();
        assert_eq!(proposals, Vec::new());

        let refs: Vec<TestProposalRef> = mls.queued_proposal_refs(&group_id).unwrap();
        assert_eq!(refs, Vec::new());
        let proposal_key = serde_json::to_vec(&(&group_id, &valid_ref)).unwrap();
        let entity: Option<TestQueuedProposal> = mls
            .read_entity(QUEUED_PROPOSAL_LABEL, proposal_key)
            .unwrap();
        assert_eq!(entity, None);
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

            mls.queue_proposal(
                &group_id,
                &TestProposalRef(vec![0x11]),
                &TestQueuedProposal(vec![0x22]),
            )
            .unwrap();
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
                let rows: i64 = mls
                    .lock()
                    .unwrap()
                    .query_row(
                        "SELECT COUNT(*) FROM openmls_values WHERE label = ?1",
                        rusqlite::params![label.as_bytes()],
                        |row| row.get(0),
                    )
                    .unwrap();
                assert_eq!(rows, 1, "an operational read error cleared the queue");
            }
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct TestKeyPackageRef(Vec<u8>);

    impl Key<CURRENT_VERSION> for TestKeyPackageRef {}
    impl traits::HashReference<CURRENT_VERSION> for TestKeyPackageRef {}

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct TestKeyPackage(Vec<u8>);

    impl Entity<CURRENT_VERSION> for TestKeyPackage {}
    impl traits::KeyPackage<CURRENT_VERSION> for TestKeyPackage {}

    /// The engine retires stored KeyPackage bundles by parsing them as JSON
    /// and deletes every one it cannot parse, so these rows must stay JSON
    /// while other labels move to MessagePack, and a deletion by storage key
    /// must remove that bundle's private material and no other.
    #[test]
    fn key_package_bundles_stay_json_and_delete_by_storage_key() {
        use cgka_traits::storage::KeyPackageBundleStorage;

        let store = SqliteAccountStorage::in_memory().unwrap();
        let mls = &store.openmls;
        let (kept, retired) = (TestKeyPackageRef(vec![1]), TestKeyPackageRef(vec![2]));
        mls.write_key_package(&kept, &TestKeyPackage(vec![7]))
            .unwrap();
        mls.write_key_package(&retired, &TestKeyPackage(vec![8]))
            .unwrap();

        let bundles = store.stored_key_package_bundles().unwrap();
        let decode = |value: &[u8]| serde_json::from_slice::<TestKeyPackage>(value).unwrap();
        let mut decoded = bundles
            .iter()
            .map(|bundle| decode(&bundle.value))
            .collect::<Vec<_>>();
        decoded.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(decoded, [TestKeyPackage(vec![7]), TestKeyPackage(vec![8])]);

        let retired_bundle = bundles
            .iter()
            .find(|bundle| decode(&bundle.value) == TestKeyPackage(vec![8]))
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
        let legacy_storage_key =
            super::super::labels::build_key(EPOCH_KEY_PAIRS_LABEL.as_bytes(), legacy_key);
        mls.write_value(
            EPOCH_KEY_PAIRS_LABEL,
            epoch_key_pairs_id_legacy(&group_id, &epoch, leaf_index).unwrap(),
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

        let current_storage_key = super::super::labels::build_key(
            EPOCH_KEY_PAIRS_LABEL.as_bytes(),
            epoch_key_pairs_id(&group_id, &epoch, leaf_index).unwrap(),
        );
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

    #[test]
    fn welcome_wrap_key_persists_across_reopen_and_deletes_atomically_with_key_package() {
        use cgka_traits::peeler::{LocalWelcomeWrapKey, WelcomeWrapKeySource};
        use cgka_traits::storage::KeyPackageBundleStorage;
        use cgka_traits::transport::Timestamp;
        use tempfile::tempdir;
        use zeroize::Zeroizing;

        #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
        struct TestKeyPackage(Vec<u8>);

        impl Entity<CURRENT_VERSION> for TestKeyPackage {}
        impl traits::KeyPackage<CURRENT_VERSION> for TestKeyPackage {}

        let dir = tempdir().unwrap();
        let db_path = dir.path().join("wrap-key.db");
        let db_key = crate::SqlCipherKey::raw([0x42; 32]);
        let kp_ref_a: openmls::prelude::KeyPackageRef =
            serde_json::from_value(serde_json::json!({ "value": { "vec": vec![0xAAu8; 32] } }))
                .unwrap();
        let kp_ref_b: openmls::prelude::KeyPackageRef =
            serde_json::from_value(serde_json::json!({ "value": { "vec": vec![0xBBu8; 32] } }))
                .unwrap();

        let key_a = LocalWelcomeWrapKey {
            key_package_ref: kp_ref_a.as_slice().to_vec(),
            kem_id: 0x647a,
            wrap_pk: vec![0x01; 1216],
            wrap_sk: Zeroizing::new(vec![0x02; 64]),
            created_at: Timestamp(1_700_000_001),
            not_after: Some(Timestamp(1_800_000_000)),
            delivery_kind: 1,
        };
        let key_b = LocalWelcomeWrapKey {
            key_package_ref: kp_ref_b.as_slice().to_vec(),
            kem_id: 0x647a,
            wrap_pk: vec![0x03; 1216],
            wrap_sk: Zeroizing::new(vec![0x04; 64]),
            created_at: Timestamp(1_700_000_002),
            not_after: Some(Timestamp(1_800_000_000)),
            delivery_kind: 1,
        };

        {
            let store = SqliteAccountStorage::open_encrypted(&db_path, &db_key).unwrap();
            store
                .openmls
                .write_key_package(&kp_ref_a, &TestKeyPackage(vec![0x10]))
                .unwrap();
            store
                .openmls
                .write_key_package(&kp_ref_b, &TestKeyPackage(vec![0x20]))
                .unwrap();
            store.put_welcome_wrap_key(&key_a).unwrap();
            store.put_welcome_wrap_key(&key_b).unwrap();

            // `stored_key_package_bundles()` only returns KEY_PACKAGE_LABEL rows.
            assert_eq!(store.stored_key_package_bundles().unwrap().len(), 2);
            assert_eq!(store.list_welcome_wrap_keys().unwrap().len(), 2);
            assert_eq!(store.local_welcome_wrap_keys().unwrap().len(), 2);
            store.close().unwrap();
        }

        // Reopen and verify persistence + companion deletion on both OpenMLS
        // `delete_key_package` and `delete_stored_key_package_bundle`.
        let reopened = SqliteAccountStorage::open_encrypted(&db_path, &db_key).unwrap();
        assert_eq!(
            reopened
                .welcome_wrap_key(kp_ref_a.as_slice())
                .unwrap()
                .expect("wrap key A persisted across reopen"),
            key_a
        );
        assert_eq!(
            reopened
                .welcome_wrap_key(kp_ref_b.as_slice())
                .unwrap()
                .expect("wrap key B persisted across reopen"),
            key_b
        );

        // Path 1: OpenMLS consumes/deletes kp_ref_a -> wrap key A deleted atomically.
        reopened.openmls.delete_key_package(&kp_ref_a).unwrap();
        assert!(
            reopened
                .welcome_wrap_key(kp_ref_a.as_slice())
                .unwrap()
                .is_none(),
            "OpenMLS delete_key_package must atomically remove companion wrap_sk"
        );
        assert!(
            reopened
                .welcome_wrap_key(kp_ref_b.as_slice())
                .unwrap()
                .is_some(),
            "unrelated wrap_sk must stay intact"
        );

        // Path 2: Bundle pruning deletes kp_ref_b by storage_key -> wrap key B deleted atomically.
        let bundles = reopened.stored_key_package_bundles().unwrap();
        assert_eq!(bundles.len(), 1);
        reopened
            .delete_stored_key_package_bundle(&bundles[0].storage_key)
            .unwrap();
        assert!(reopened.stored_key_package_bundles().unwrap().is_empty());
        assert!(
            reopened
                .welcome_wrap_key(kp_ref_b.as_slice())
                .unwrap()
                .is_none(),
            "delete_stored_key_package_bundle must atomically remove companion wrap_sk"
        );
        assert!(reopened.list_welcome_wrap_keys().unwrap().is_empty());
    }

    #[test]
    fn forget_group_local_atomically_deletes_reinit_offers_bundles_and_wrap_keys_for_group_only() {
        use cgka_traits::GroupId;
        use cgka_traits::peeler::{
            LocalWelcomeWrapKey, PQ_WELCOME_DELIVERY_KIND_PUBLISHED,
            PQ_WELCOME_DELIVERY_KIND_REINIT,
        };
        use cgka_traits::storage::{
            GroupStorage as _, IssuedPrivateKeyPackage, KeyPackageBundleStorage as _,
            PrivateKeyPackageKind, PrivateKeyPackageStorage as _, StorageProvider as _,
        };
        use cgka_traits::transport::Timestamp;
        use zeroize::Zeroizing;

        let store = SqliteAccountStorage::in_memory().unwrap();
        let gid_a = GroupId::new(vec![0xa1; 16]);
        let gid_b = GroupId::new(vec![0xb2; 16]);
        store
            .put_group(&crate::base::test_support::sample_group(
                gid_a.clone(),
                1,
                2,
            ))
            .unwrap();
        store
            .put_group(&crate::base::test_support::sample_group(
                gid_b.clone(),
                1,
                2,
            ))
            .unwrap();

        let ref_a: openmls::prelude::KeyPackageRef =
            serde_json::from_value(serde_json::json!({ "value": { "vec": vec![0xAAu8; 32] } }))
                .unwrap();
        let ref_b: openmls::prelude::KeyPackageRef =
            serde_json::from_value(serde_json::json!({ "value": { "vec": vec![0xBBu8; 32] } }))
                .unwrap();
        let ref_sibling: openmls::prelude::KeyPackageRef =
            serde_json::from_value(serde_json::json!({ "value": { "vec": vec![0xCCu8; 32] } }))
                .unwrap();
        let ref_published: openmls::prelude::KeyPackageRef =
            serde_json::from_value(serde_json::json!({ "value": { "vec": vec![0xDDu8; 32] } }))
                .unwrap();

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
        store
            .put_welcome_wrap_key(&LocalWelcomeWrapKey {
                key_package_ref: ref_a.as_slice().to_vec(),
                kem_id: 0x647a,
                wrap_pk: vec![0x01; 1216],
                wrap_sk: Zeroizing::new(vec![0x11; 64]),
                created_at: Timestamp(1_700_000_001),
                not_after: Some(Timestamp(1_800_000_000)),
                delivery_kind: PQ_WELCOME_DELIVERY_KIND_REINIT,
            })
            .unwrap();
        store
            .put_welcome_wrap_key(&LocalWelcomeWrapKey {
                key_package_ref: ref_b.as_slice().to_vec(),
                kem_id: 0x647a,
                wrap_pk: vec![0x02; 1216],
                wrap_sk: Zeroizing::new(vec![0x22; 64]),
                created_at: Timestamp(1_700_000_002),
                not_after: Some(Timestamp(1_800_000_000)),
                delivery_kind: PQ_WELCOME_DELIVERY_KIND_REINIT,
            })
            .unwrap();
        store
            .put_welcome_wrap_key(&LocalWelcomeWrapKey {
                key_package_ref: ref_published.as_slice().to_vec(),
                kem_id: 0x647a,
                wrap_pk: vec![0x03; 1216],
                wrap_sk: Zeroizing::new(vec![0x33; 64]),
                created_at: Timestamp(1_700_000_003),
                not_after: Some(Timestamp(1_800_000_000)),
                delivery_kind: PQ_WELCOME_DELIVERY_KIND_PUBLISHED,
            })
            .unwrap();

        for (kp_ref, kind) in [
            (
                ref_a.as_slice().to_vec(),
                PrivateKeyPackageKind::ReInitOffer {
                    old_group_id: gid_a.clone(),
                    old_leaf_index: 1,
                    old_leaf_signature_key: vec![0x51; 32],
                    target_ciphersuite: 0x0020,
                    answered_request_ids: vec![],
                },
            ),
            (
                ref_b.as_slice().to_vec(),
                PrivateKeyPackageKind::ReInitOffer {
                    old_group_id: gid_b.clone(),
                    old_leaf_index: 1,
                    old_leaf_signature_key: vec![0x52; 32],
                    target_ciphersuite: 0x0020,
                    answered_request_ids: vec![],
                },
            ),
            (
                ref_sibling.as_slice().to_vec(),
                PrivateKeyPackageKind::Sibling,
            ),
        ] {
            store
                .put_issued_private_key_package(&IssuedPrivateKeyPackage {
                    key_package_ref: kp_ref,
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

        assert!(
            store
                .forget_group_local(&gid_a, Timestamp(1_700_000_050))
                .unwrap()
        );

        assert!(
            store
                .issued_private_key_package(ref_a.as_slice())
                .unwrap()
                .is_none()
        );
        assert!(store.welcome_wrap_key(ref_a.as_slice()).unwrap().is_none());
        let bundle_deleted: Option<TestKeyPackage> =
            store.mls_storage().key_package(&ref_a).unwrap();
        assert!(bundle_deleted.is_none());

        assert!(
            store
                .issued_private_key_package(ref_b.as_slice())
                .unwrap()
                .is_some()
        );
        assert!(store.welcome_wrap_key(ref_b.as_slice()).unwrap().is_some());
        let bundle_b: Option<TestKeyPackage> = store.mls_storage().key_package(&ref_b).unwrap();
        assert!(bundle_b.is_some());

        assert!(
            store
                .issued_private_key_package(ref_sibling.as_slice())
                .unwrap()
                .is_some()
        );
        let bundle_sib: Option<TestKeyPackage> =
            store.mls_storage().key_package(&ref_sibling).unwrap();
        assert!(bundle_sib.is_some());

        assert!(
            store
                .welcome_wrap_key(ref_published.as_slice())
                .unwrap()
                .is_some()
        );
        assert_eq!(store.list_welcome_wrap_keys().unwrap().len(), 2);
        assert_eq!(store.stored_key_package_bundles().unwrap().len(), 3);
    }
}

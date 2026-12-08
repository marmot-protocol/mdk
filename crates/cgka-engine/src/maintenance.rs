//! Maintenance operations that need OpenMLS state.
//!
//! Scheduling and transport policy live above the engine, and so do the
//! account records it runs on: the session reads and writes them on its own
//! storage handle (mdk#2602). What stays here touches OpenMLS state too:
//! KeyPackage staging and promotion write OpenMLS material and the lifecycle
//! record in one transaction, and the own-leaf hash reads the MLS group.
//! Source-bound member recovery additionally owns an engine-side Preparing
//! descriptor before staging; only Prepared publications may escape to callers.
//! Restored own checkpoints also retain a mandatory rotation obligation here:
//! their application sender ratchet may already have been used before rewind.

use crate::engine::Engine;
use crate::provider::EngineOpenMlsProvider;
use cgka_traits::engine::{KeyPackage, SendIntent, SendResult};
use cgka_traits::error::EngineError;
use cgka_traits::group_recovery::GroupRecoverySource;
use cgka_traits::maintenance::{
    GroupEvolutionPhase, GroupEvolutionSemantic, KeyPackageLifecycleState, MaintenanceObligation,
    MaintenancePhase, MaintenanceTrigger, PendingKeyPackageReplacement,
    RetainedKeyPackagePrivateMaterial, TransportFanoutTarget,
};
use cgka_traits::message::{
    MessageRecord, MessageState, StoredMessagePayload, UnsealedWelcomeOrigin,
};
use cgka_traits::storage::{StorageError, StorageProvider};
use cgka_traits::transport::Timestamp;
use cgka_traits::types::{EpochId, GroupId, MemberId, MessageId};
use openmls::prelude::{MlsGroup, MlsMessageBodyIn, MlsMessageIn};
use openmls_traits::OpenMlsProvider as _;
use sha2::{Digest, Sha256};
use tls_codec::{Deserialize as _, Serialize as _, VLBytes};

const REPLAY_ROTATION_PREFIX: &[u8] = b"marmot-replay-rotation-v1/";

fn replay_rotation_id(group_id: &GroupId, group: &MlsGroup) -> MessageId {
    let mut hash = Sha256::new();
    hash.update(REPLAY_ROTATION_PREFIX);
    hash.update((group_id.as_slice().len() as u64).to_be_bytes());
    hash.update(group_id.as_slice());
    let epoch = group.epoch().as_u64().to_be_bytes();
    hash.update(epoch);
    hash.update(group.epoch_authenticator().as_slice());
    // Maintenance ids are opaque byte strings, not transport event ids.
    // Retention can read this local epoch without loading old key material.
    let mut id = Vec::with_capacity(REPLAY_ROTATION_PREFIX.len() + 8 + 32);
    id.extend_from_slice(REPLAY_ROTATION_PREFIX);
    id.extend_from_slice(&epoch);
    id.extend_from_slice(&hash.finalize());
    MessageId::new(id)
}

/// The caller has already pruned exact checkpoints at this same boundary.
/// Never prune a marker whose epoch can still be installed by replay.
pub(crate) fn prune_replay_rotations<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
    oldest_retained_epoch: u64,
) -> Result<(), StorageError> {
    let Some(maintenance) = storage.maintenance_storage() else {
        return Ok(());
    };
    for obligation in maintenance.list_maintenance_obligations_for_group(group_id)? {
        let Some(suffix) = obligation
            .id
            .as_slice()
            .strip_prefix(REPLAY_ROTATION_PREFIX)
        else {
            continue;
        };
        if suffix.len() != 8 + 32 {
            continue;
        }
        let mut epoch = [0; 8];
        epoch.copy_from_slice(&suffix[..8]);
        if u64::from_be_bytes(epoch) < oldest_retained_epoch {
            maintenance.delete_maintenance_obligation(&obligation.id)?;
        }
    }
    Ok(())
}

/// Called only by canonical apply, inside its rollback unit, never by probes.
/// Keep the obligation even after completion: revisiting this epoch must not
/// reuse its sender ratchet. Ordinary phase changes cannot release this gate.
/// `created_at` is the apply's wall-clock time.
pub(crate) fn require_replay_rotation<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
    group: &MlsGroup,
    created_at: Timestamp,
) -> Result<(), EngineError> {
    let maintenance = storage
        .maintenance_storage()
        .ok_or_else(|| EngineError::Backend("maintenance storage is unavailable".into()))?;
    let id = replay_rotation_id(group_id, group);
    if maintenance.maintenance_obligation(&id)?.is_some() {
        return Ok(());
    }
    let leaf = group
        .own_leaf_node()
        .ok_or_else(|| EngineError::Backend("group has no local leaf".into()))?
        .tls_serialize_detached()
        .map_err(|error| EngineError::Serialize(format!("{error:?}")))?;
    maintenance.put_maintenance_obligation(&MaintenanceObligation {
        id,
        group_id: group_id.clone(),
        trigger: MaintenanceTrigger::Manual,
        phase: MaintenancePhase::Retry,
        created_at,
        operational_target_at: None,
        overdue: false,
        eose_deadline_at: None,
        grace_until: None,
        quiet_since: None,
        own_leaf_baseline_hash: Some(Sha256::digest(leaf).to_vec()),
        sampled_jitter_ms: 0,
        not_before: None,
        attempt_count: 0,
        semantic_rearm_count: 0,
        last_failure_code: None,
    })?;
    Ok(())
}

pub(crate) fn replay_rotation_required<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
    group: &MlsGroup,
) -> Result<bool, EngineError> {
    // Such a backend cannot successfully install an own checkpoint above.
    let Some(maintenance) = storage.maintenance_storage() else {
        return Ok(false);
    };
    Ok(maintenance
        .maintenance_obligation(&replay_rotation_id(group_id, group))?
        .is_some())
}

impl<S: StorageProvider> Engine<S> {
    /// Record a fully validated, unexposed recovery before OpenMLS can stage it.
    pub(crate) fn prepare_member_recovery(
        &self,
        group_id: &GroupId,
        group: &openmls::group::MlsGroup,
        recoveries: &[cgka_traits::group_recovery::GroupMemberRecovery],
    ) -> Result<cgka_traits::maintenance::DurableGroupEvolution, EngineError> {
        use cgka_traits::maintenance::{
            DurableGroupEvolution, GroupEvolutionPhase, GroupEvolutionSemantic,
        };
        let source = recoveries
            .first()
            .ok_or_else(|| EngineError::Other("recovery requires member grants".into()))?;
        let mut grant_hashes = Vec::with_capacity(recoveries.len());
        let mut request_ids = Vec::with_capacity(recoveries.len());
        for recovery in recoveries {
            if recovery.source.epoch != source.source.epoch
                || recovery.source.epoch_authenticator_hash
                    != source.source.epoch_authenticator_hash
                || request_ids.contains(&recovery.request_id)
            {
                return Err(EngineError::GroupRecoverySourceMismatch {
                    group_id: group_id.clone(),
                });
            }
            let payload = cgka_traits::group_recovery::group_recovery_grant_bytes(
                group_id,
                self.identity.self_id(),
                &recovery.request_id,
                recovery.expires_at,
                &recovery.source,
                &recovery.key_package,
            )
            .map_err(EngineError::Peeler)?;
            let mut hash = Sha256::new();
            hash.update(b"mdk/group-recovery/evolution-grant/v1\0");
            hash.update((recovery.member.as_slice().len() as u64).to_be_bytes());
            hash.update(recovery.member.as_slice());
            hash.update((payload.len() as u64).to_be_bytes());
            hash.update(payload);
            hash.update((recovery.device_signature.len() as u64).to_be_bytes());
            hash.update(&recovery.device_signature);
            grant_hashes.push(<[u8; 32]>::from(hash.finalize()));
            request_ids.push(recovery.request_id);
        }
        grant_hashes.sort_unstable();
        request_ids.sort_unstable();
        let mut hash = Sha256::new();
        hash.update(b"mdk/group-recovery/evolution/v1\0");
        hash.update((group_id.as_slice().len() as u64).to_be_bytes());
        hash.update(group_id.as_slice());
        hash.update((grant_hashes.len() as u64).to_be_bytes());
        for grant in grant_hashes {
            hash.update(grant);
        }
        let own_leaf = group
            .own_leaf_node()
            .ok_or_else(|| EngineError::Backend("group has no local leaf".into()))?
            .tls_serialize_detached()
            .map_err(|error| EngineError::Serialize(format!("{error:?}")))?;
        let evolution = DurableGroupEvolution {
            id: cgka_traits::types::MessageId::new(hash.finalize().to_vec()),
            group_id: group_id.clone(),
            source_epoch: source.source.epoch,
            target_epoch: EpochId(source.source.epoch.0.saturating_add(1)),
            phase: GroupEvolutionPhase::Preparing,
            semantic: GroupEvolutionSemantic::RecoverMembers {
                request_ids,
                source_authenticator_hash: source.source.epoch_authenticator_hash,
            },
            own_leaf_before_hash: Some(Sha256::digest(own_leaf).to_vec()),
            removal_members: recoveries
                .iter()
                .map(|recovery| recovery.member.as_slice().to_vec())
                .collect(),
            signed_message_id: None,
            pending_ref: None,
        };
        self.storage.with_transaction(|storage| {
            let maintenance = storage
                .maintenance_storage()
                .ok_or_else(|| EngineError::Backend("maintenance storage is unavailable".into()))?;
            // Never replace an immutable or possibly exposed publication, even
            // when the caller supplies the exact same grant a second time.
            // An ordinary artifact left by hydration fallback owns only its
            // original source; recovery publications remain immutable across
            // source changes.
            if maintenance.group_evolution(&evolution.id)?.is_some()
                || maintenance
                    .list_group_evolutions_for_group(group_id)?
                    .iter()
                    .any(|record| {
                        if !matches!(
                            record.phase,
                            GroupEvolutionPhase::Preparing
                                | GroupEvolutionPhase::Prepared
                                | GroupEvolutionPhase::Attempting
                        ) {
                            return false;
                        }
                        if matches!(
                            &record.semantic,
                            GroupEvolutionSemantic::RecoverMembers { .. }
                        ) {
                            return true;
                        }
                        // Native validation proved there is no pending commit.
                        // Without a signed artifact, ordinary Preparing owns nothing.
                        if record.phase == GroupEvolutionPhase::Preparing
                            && record.signed_message_id.is_none()
                        {
                            return false;
                        }
                        record.source_epoch == evolution.source_epoch
                            && record.own_leaf_before_hash == evolution.own_leaf_before_hash
                    })
            {
                return Err(EngineError::GroupRecoveryUnsettled {
                    group_id: group_id.clone(),
                });
            }
            // A re-sync descriptor left without staging owns nothing (OpenMLS
            // holds no pending commit here); two Preparing rows would
            // quarantine the group on reopen.
            for record in maintenance.list_group_evolutions_for_group(group_id)? {
                if record.phase == GroupEvolutionPhase::Preparing
                    && record.signed_message_id.is_none()
                    && matches!(record.semantic, GroupEvolutionSemantic::ResyncMember { .. })
                {
                    maintenance.delete_group_evolution(&record.id)?;
                }
            }
            maintenance.put_group_evolution(&evolution)?;
            Ok::<_, EngineError>(())
        })?;
        Ok(evolution)
    }

    /// Record a member re-sync before OpenMLS can stage its remove-and-add
    /// commit. Like a recovery's descriptor, `Preparing` proves no
    /// publication escaped, so hydration may abandon the commit; binding the
    /// commit's first fanout retires it (see [`retire_bound_resync_evolution`]).
    pub(crate) fn prepare_member_resync(
        &self,
        group_id: &GroupId,
        group: &openmls::group::MlsGroup,
        member: &MemberId,
    ) -> Result<cgka_traits::maintenance::DurableGroupEvolution, EngineError> {
        use cgka_traits::maintenance::{
            DurableGroupEvolution, GroupEvolutionPhase, GroupEvolutionSemantic,
        };
        let source_epoch = EpochId(group.epoch().as_u64());
        let own_leaf = group
            .own_leaf_node()
            .ok_or_else(|| EngineError::Backend("group has no local leaf".into()))?
            .tls_serialize_detached()
            .map_err(|error| EngineError::Serialize(format!("{error:?}")))?;
        let own_leaf_hash = Sha256::digest(&own_leaf).to_vec();
        let mut hash = Sha256::new();
        hash.update(b"mdk/member-resync/evolution/v1\0");
        hash.update((group_id.as_slice().len() as u64).to_be_bytes());
        hash.update(group_id.as_slice());
        hash.update(source_epoch.0.to_be_bytes());
        hash.update(&own_leaf_hash);
        hash.update((member.as_slice().len() as u64).to_be_bytes());
        hash.update(member.as_slice());
        let evolution = DurableGroupEvolution {
            id: cgka_traits::types::MessageId::new(hash.finalize().to_vec()),
            group_id: group_id.clone(),
            source_epoch,
            target_epoch: EpochId(source_epoch.0.saturating_add(1)),
            phase: GroupEvolutionPhase::Preparing,
            semantic: GroupEvolutionSemantic::ResyncMember {
                member: member.as_slice().to_vec(),
            },
            own_leaf_before_hash: Some(own_leaf_hash),
            removal_members: vec![member.as_slice().to_vec()],
            signed_message_id: None,
            pending_ref: None,
        };
        self.storage.with_transaction(|storage| {
            let maintenance = storage
                .maintenance_storage()
                .ok_or_else(|| EngineError::Backend("maintenance storage is unavailable".into()))?;
            // OpenMLS refuses a second staged commit, so a live descriptor
            // here is one an earlier attempt left without staging: it owns
            // nothing and the new attempt replaces it. Anything that may own
            // a signed commit settles first.
            for record in maintenance.list_group_evolutions_for_group(group_id)? {
                let live = matches!(
                    record.phase,
                    GroupEvolutionPhase::Preparing
                        | GroupEvolutionPhase::Prepared
                        | GroupEvolutionPhase::Attempting
                );
                if !live {
                    continue;
                }
                let unstaged_resync = record.phase == GroupEvolutionPhase::Preparing
                    && record.signed_message_id.is_none()
                    && matches!(record.semantic, GroupEvolutionSemantic::ResyncMember { .. });
                if unstaged_resync {
                    maintenance.delete_group_evolution(&record.id)?;
                } else if matches!(
                    record.semantic,
                    GroupEvolutionSemantic::RecoverMembers { .. }
                        | GroupEvolutionSemantic::ResyncMember { .. }
                ) {
                    return Err(EngineError::GroupRecoveryUnsettled {
                        group_id: group_id.clone(),
                    });
                }
            }
            maintenance.put_group_evolution(&evolution)?;
            Ok::<_, EngineError>(())
        })?;
        Ok(evolution)
    }

    pub(crate) fn needs_replay_rotation(
        &mut self,
        group_id: &GroupId,
    ) -> Result<bool, EngineError> {
        let group = self
            .take_mls_group(group_id)?
            .ok_or_else(|| EngineError::UnknownGroup(group_id.clone()))?;
        let result = replay_rotation_required(self.storage.as_ref(), group_id, &group);
        self.return_unmodified_mls_group(group_id, group);
        result
    }

    pub(crate) fn stage_replay_rotation(
        &mut self,
        group_id: &GroupId,
    ) -> Result<bool, EngineError> {
        if self
            .epoch_manager
            .state(group_id)
            .is_some_and(|state| !state.is_stable())
            || self.leave_in_progress(group_id)?
            || self.disbanding_in_progress(group_id)?
            || self.reinitializing_in_progress(group_id)?
            || !self.needs_replay_rotation(group_id)?
        {
            return Ok(false);
        }
        let SendResult::GroupEvolution {
            msg,
            pending,
            welcomes,
        } = self.do_send_ready(SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        })?
        else {
            return Err(EngineError::Backend(
                "replay rotation produced no commit".into(),
            ));
        };
        self.auto_publish_buf.push_back(cgka_traits::AutoPublish {
            msg,
            pending,
            welcomes,
        });
        Ok(true)
    }

    pub(crate) fn maintenance_storage(
        &self,
    ) -> Result<&dyn cgka_traits::storage::MaintenanceStorage, EngineError> {
        self.storage
            .maintenance_storage()
            .ok_or_else(|| EngineError::Backend("maintenance storage is unavailable".into()))
    }

    /// Atomically generate a private KeyPackage bundle under `self.ciphersuite`
    /// and persist the replacement lifecycle intent that owns it.
    pub fn stage_key_package_replacement(
        &mut self,
        state: &mut KeyPackageLifecycleState,
        authored_created_at: Timestamp,
        refresh_after_secs: u64,
        targets: Vec<TransportFanoutTarget>,
    ) -> Result<KeyPackage, EngineError> {
        self.stage_key_package_replacement_for_ciphersuite(
            state,
            authored_created_at,
            refresh_after_secs,
            targets,
            self.ciphersuite,
        )
    }

    /// Atomically generate a private KeyPackage bundle under `ciphersuite` and
    /// persist the replacement lifecycle intent that owns it.
    ///
    /// The replacement is due for its own refresh `refresh_after_secs` after
    /// `authored_created_at`, its publication time, or at its `not_after` if
    /// that is earlier.
    pub fn stage_key_package_replacement_for_ciphersuite_id(
        &mut self,
        state: &mut KeyPackageLifecycleState,
        authored_created_at: Timestamp,
        refresh_after_secs: u64,
        targets: Vec<TransportFanoutTarget>,
        ciphersuite_id: u16,
    ) -> Result<KeyPackage, EngineError> {
        let ciphersuite =
            openmls_traits::types::Ciphersuite::try_from(ciphersuite_id).map_err(|_| {
                EngineError::UnsupportedCiphersuite {
                    got: ciphersuite_id,
                    required: u16::from(self.ciphersuite),
                }
            })?;
        self.stage_key_package_replacement_for_ciphersuite(
            state,
            authored_created_at,
            refresh_after_secs,
            targets,
            ciphersuite,
        )
    }

    pub fn stage_key_package_replacement_for_ciphersuite(
        &mut self,
        state: &mut KeyPackageLifecycleState,
        authored_created_at: Timestamp,
        refresh_after_secs: u64,
        targets: Vec<TransportFanoutTarget>,
        ciphersuite: openmls_traits::types::Ciphersuite,
    ) -> Result<KeyPackage, EngineError> {
        self.ensure_ciphersuite_supported(ciphersuite)?;
        let (staged, key_package) = self.storage.with_transaction(|storage| {
            let key_package = self.build_fresh_key_package_for_ciphersuite(storage, ciphersuite)?;
            let metadata = crate::key_package::key_package_metadata(&key_package)?;
            let mut staged = state.clone();
            // An older pending artifact may have reached a relay even without
            // a recorded ACK. Retain its private material when superseding it;
            // the replacement and this ownership transfer commit together. Its
            // grace period starts once a replacement is confirmed, or now if a
            // Welcome already consumed it (mdk#2352).
            if let Some(previous) = staged.pending_replacement.take() {
                staged
                    .retained_private_material
                    .push(RetainedKeyPackagePrivateMaterial {
                        key_package: previous.key_package,
                        key_package_ref: previous.key_package_ref,
                        not_after: previous.not_after,
                        replaced_at: authored_created_at,
                        consumed: previous.consumed_at.is_some(),
                        authored_event_id: previous.signed_event.map(|event| event.id),
                        awaiting_confirmed_replacement: previous.consumed_at.is_none(),
                    });
            }
            staged.pending_replacement = Some(PendingKeyPackageReplacement {
                generation_revision: cgka_traits::maintenance::KEY_PACKAGE_GENERATION_REVISION,
                key_package: key_package.clone(),
                key_package_ref: hex::decode(&metadata.key_package_ref_hex)
                    .map_err(|error| EngineError::Serialize(error.to_string()))?,
                authored_created_at,
                not_before: Timestamp(metadata.not_before),
                not_after: Timestamp(metadata.not_after),
                refresh_at: Timestamp(
                    authored_created_at
                        .0
                        .saturating_add(refresh_after_secs)
                        .min(metadata.not_after),
                ),
                signed_event: None,
                targets,
                attempt_count: 0,
                last_failure_code: None,
                consumed_at: None,
            });
            staged.phase = MaintenancePhase::PendingPublication;
            storage
                .maintenance_storage()
                .ok_or_else(|| EngineError::Backend("maintenance storage is unavailable".into()))?
                .put_key_package_lifecycle(u16::from(ciphersuite), &staged)?;
            Ok::<_, EngineError>((staged, key_package))
        })?;
        *state = staged;
        Ok(key_package)
    }

    /// Atomically update lifecycle authority under `self.ciphersuite` and
    /// retire a prior private init key.
    pub fn promote_key_package_lifecycle(
        &mut self,
        retired: &[KeyPackage],
        state: &KeyPackageLifecycleState,
    ) -> Result<(), EngineError> {
        self.promote_key_package_lifecycle_for_ciphersuite(retired, state, self.ciphersuite)
    }

    /// Atomically update lifecycle authority under `ciphersuite` and retire a
    /// prior private init key. The network acknowledgement must happen before
    /// callers invoke this method.
    pub fn promote_key_package_lifecycle_for_ciphersuite_id(
        &mut self,
        retired: &[KeyPackage],
        state: &KeyPackageLifecycleState,
        ciphersuite_id: u16,
    ) -> Result<(), EngineError> {
        let ciphersuite =
            openmls_traits::types::Ciphersuite::try_from(ciphersuite_id).map_err(|_| {
                EngineError::UnsupportedCiphersuite {
                    got: ciphersuite_id,
                    required: u16::from(self.ciphersuite),
                }
            })?;
        self.promote_key_package_lifecycle_for_ciphersuite(retired, state, ciphersuite)
    }

    /// Atomically update lifecycle authority under `ciphersuite` and retire a
    /// prior private init key. The network acknowledgement must happen before
    /// callers invoke this method.
    pub fn promote_key_package_lifecycle_for_ciphersuite(
        &mut self,
        retired: &[KeyPackage],
        state: &KeyPackageLifecycleState,
        ciphersuite: openmls_traits::types::Ciphersuite,
    ) -> Result<(), EngineError> {
        self.ensure_ciphersuite_supported(ciphersuite)?;
        self.retire_key_package_entries(
            retired.iter().map(|previous| (None, previous)),
            state,
            u16::from(ciphersuite),
        )
    }

    /// Atomically delete expired private KeyPackage bundles and persist `state`
    /// for `ciphersuite_id`, without requiring `ciphersuite_id` to be currently
    /// enabled in [`Self::supported_ciphersuites`] (for cleanup of disabled
    /// secondary suites).
    pub fn retire_key_package_lifecycle_material(
        &mut self,
        retired: &[(Option<Vec<u8>>, KeyPackage)],
        state: &KeyPackageLifecycleState,
        ciphersuite_id: u16,
    ) -> Result<(), EngineError> {
        self.retire_key_package_entries(
            retired
                .iter()
                .map(|(known_ref, previous)| (known_ref.as_deref(), previous)),
            state,
            ciphersuite_id,
        )
    }

    fn retire_key_package_entries<'a>(
        &mut self,
        retired: impl IntoIterator<Item = (Option<&'a [u8]>, &'a KeyPackage)>,
        state: &KeyPackageLifecycleState,
        ciphersuite_id: u16,
    ) -> Result<(), EngineError> {
        let entries: Vec<_> = retired.into_iter().collect();
        self.storage.with_transaction(|storage| {
            let provider = EngineOpenMlsProvider::<S>::new(&self.crypto, storage.mls_storage());
            for (known_ref, previous) in &entries {
                let reference = if let Some(ref_bytes) = known_ref.filter(|b| !b.is_empty()) {
                    openmls::prelude::KeyPackageRef::tls_deserialize_exact(
                        VLBytes::new(ref_bytes.to_vec())
                            .tls_serialize_detached()
                            .map_err(|error| {
                                EngineError::Serialize(format!("key_package ref: {error:?}"))
                            })?,
                    )
                    .map_err(|error| {
                        EngineError::Serialize(format!("key_package ref: {error:?}"))
                    })?
                } else {
                    let msg =
                        MlsMessageIn::tls_deserialize_exact(previous.bytes()).map_err(|error| {
                            EngineError::Serialize(format!("key_package deserialize: {error:?}"))
                        })?;
                    let key_package = match msg.extract() {
                        MlsMessageBodyIn::KeyPackage(key_package) => key_package,
                        _ => {
                            return Err(EngineError::Serialize(
                                "MLS message did not carry a KeyPackage".into(),
                            ));
                        }
                    };
                    let key_package = crate::key_package::validate_key_package_for_retirement(
                        key_package,
                        provider.crypto(),
                    )?;
                    key_package.hash_ref(provider.crypto()).map_err(|error| {
                        EngineError::Backend(format!("key_package ref: {error:?}"))
                    })?
                };
                use openmls_traits::storage::StorageProvider as OpenMlsStorageProvider;
                OpenMlsStorageProvider::delete_key_package(provider.storage(), &reference)
                    .map_err(|error| {
                        EngineError::Backend(format!("key_package delete: {error:?}"))
                    })?;
                storage.delete_welcome_wrap_key(reference.as_slice())?;
            }
            storage
                .maintenance_storage()
                .ok_or_else(|| EngineError::Backend("maintenance storage is unavailable".into()))?
                .put_key_package_lifecycle(ciphersuite_id, state)?;
            Ok::<_, EngineError>(())
        })
    }

    pub(crate) fn recovery_source_for_group(
        &self,
        group_id: &GroupId,
        group: &openmls::group::MlsGroup,
        member: &MemberId,
        device_key_hash: &[u8; 32],
    ) -> Result<GroupRecoverySource, EngineError> {
        self.ensure_group_live(group_id)?;
        let record = self.live_group_record(group_id)?;
        if record.is_terminal() {
            return Err(EngineError::NotAMember {
                group_id: group_id.clone(),
            });
        }
        if self.new_protocol_profile == cgka_traits::group::ProtocolProfile::Current
            && record.protocol_profile == cgka_traits::group::ProtocolProfile::Legacy
        {
            return Err(EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            });
        }
        if record.unrecoverable || self.epoch_manager.is_unrecoverable(group_id) {
            return Err(EngineError::GroupUnrecoverableRepairRequired {
                group_id: group_id.clone(),
            });
        }
        if crate::app_components::group_requires_device_roster(group)? {
            return Err(EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            });
        }
        if self.leave_in_progress(group_id)?
            || self.disbanding_in_progress(group_id)?
            || self.reinitializing_in_progress(group_id)?
            || !self
                .epoch_manager
                .state(group_id)
                .is_some_and(|state| state.is_stable())
            || group.pending_commit().is_some()
            || group.has_pending_proposals()
            || self.has_unresolved_convergence_inputs(group_id)?
        {
            return Err(EngineError::GroupRecoveryUnsettled {
                group_id: group_id.clone(),
            });
        }
        if crate::commit_class::classify_member_edit(group, self.identity.self_id(), member)?
            .requires_admin()
        {
            crate::app_components::require_admin(group, group_id, self.identity.self_id())?;
        }
        let epoch = EpochId(group.epoch().as_u64());
        if record.epoch != epoch {
            return Err(EngineError::GroupRecoveryUnsettled {
                group_id: group_id.clone(),
            });
        }
        let coordinator_key_hash = Sha256::digest(
            group
                .own_leaf_node()
                .ok_or_else(|| EngineError::Backend("group has no local leaf".into()))?
                .signature_key()
                .as_slice(),
        )
        .into();
        let (leaf_index, leaf) = crate::app_components::group_tree_leaves(group)
            .find(|(_, leaf)| {
                <[u8; 32]>::from(Sha256::digest(leaf.signature_key().as_slice()))
                    == *device_key_hash
            })
            .map(|(index, leaf)| (index.u32(), leaf))
            .ok_or_else(|| EngineError::UnknownMember {
                group_id: group_id.clone(),
                member: member.clone(),
            })?;
        if crate::identity::validated_member_id_of_leaf(leaf)? != *member {
            return Err(EngineError::UnknownMember {
                group_id: group_id.clone(),
                member: member.clone(),
            });
        }
        if leaf_index == group.own_leaf_index().u32() {
            return Err(EngineError::UnknownMember {
                group_id: group_id.clone(),
                member: member.clone(),
            });
        }
        let bytes = leaf
            .tls_serialize_detached()
            .map_err(|error| EngineError::Serialize(format!("{error:?}")))?;
        Ok(GroupRecoverySource {
            epoch,
            epoch_authenticator_hash: Sha256::digest(group.epoch_authenticator().as_slice()).into(),
            leaf_index,
            leaf_hash: Sha256::digest(bytes).into(),
            device_key_hash: *device_key_hash,
            coordinator_key_hash,
        })
    }

    pub(crate) fn do_group_recovery_source(
        &self,
        group_id: &GroupId,
        member: &MemberId,
        device_key_hash: &[u8; 32],
    ) -> Result<GroupRecoverySource, EngineError> {
        self.ensure_group_live(group_id)?;
        let group = self.load_mls_group(group_id)?;
        self.recovery_source_for_group(group_id, &group, member, device_key_hash)
    }

    pub(crate) fn validate_recovery_for_group(
        &self,
        group_id: &GroupId,
        group: &openmls::group::MlsGroup,
        profile: cgka_traits::group::ProtocolProfile,
        required: &cgka_traits::capabilities::GroupCapabilities,
        recovery: &cgka_traits::group_recovery::GroupMemberRecovery,
    ) -> Result<openmls::prelude::KeyPackage, EngineError> {
        use openmls_traits::crypto::OpenMlsCrypto as _;
        use openmls_traits::types::SignatureScheme;
        let group_ciphersuite = group.ciphersuite();
        let signature_scheme = group_ciphersuite.signature_algorithm();
        let sig_len_ok = if signature_scheme == SignatureScheme::ED25519 {
            recovery.device_signature.len() == 64
        } else {
            !recovery.device_signature.is_empty()
                && recovery.device_signature.len()
                    <= cgka_traits::group_recovery::MAX_GROUP_RECOVERY_SIGNATURE_BYTES
        };
        let source = &recovery.source;
        let mismatch = || EngineError::GroupRecoverySourceMismatch {
            group_id: group_id.clone(),
        };
        if self.recovery_source_for_group(
            group_id,
            group,
            &recovery.member,
            &source.device_key_hash,
        )? != *source
            || recovery.expires_at <= self.wall_clock.now().0
            || !sig_len_ok
        {
            return Err(mismatch());
        }
        let parsed = self
            .parse_group_key_package(&recovery.key_package, profile, required)
            .map_err(|_| mismatch())?;
        if parsed.ciphersuite() != group_ciphersuite {
            return Err(mismatch());
        }
        let package_hash: [u8; 32] =
            Sha256::digest(parsed.leaf_node().signature_key().as_slice()).into();
        if crate::identity::validated_member_id_of_leaf(parsed.leaf_node())? != recovery.member
            || package_hash != source.device_key_hash
        {
            return Err(mismatch());
        }
        let payload = cgka_traits::group_recovery::group_recovery_grant_bytes(
            group_id,
            self.identity.self_id(),
            &recovery.request_id,
            recovery.expires_at,
            source,
            &recovery.key_package,
        )
        .map_err(|_| mismatch())?;
        let target = group
            .member_at(openmls::prelude::LeafNodeIndex::new(source.leaf_index))
            .ok_or_else(mismatch)?;
        self.crypto
            .verify_signature(
                signature_scheme,
                &payload,
                &target.signature_key,
                &recovery.device_signature,
            )
            .map_err(|_| mismatch())?;
        Ok(parsed)
    }

    pub(crate) fn do_validate_member_recovery(
        &self,
        group_id: &GroupId,
        recovery: &cgka_traits::group_recovery::GroupMemberRecovery,
    ) -> Result<(), EngineError> {
        self.ensure_group_live(group_id)?;
        let group = self.load_mls_group(group_id)?;
        let record = self.live_group_record(group_id)?;
        let mut required = record.required_capabilities.clone();
        crate::capability_manager::merge_capabilities(
            &mut required,
            &crate::capability_manager::required_role_capabilities_from_group(&group),
        );
        self.validate_recovery_for_group(
            group_id,
            &group,
            record.protocol_profile,
            &required,
            recovery,
        )
        .map(|_| ())
    }

    pub(crate) fn do_sign_group_recovery(
        &self,
        group_id: &GroupId,
        coordinator: &MemberId,
        message: &cgka_traits::group_recovery::GroupRecoveryMessage,
    ) -> Result<Vec<u8>, EngineError> {
        use cgka_traits::group_recovery::{GroupRecoveryBody, group_recovery_grant_bytes};
        use openmls_traits::signatures::Signer as _;
        self.ensure_group_live(group_id)?;
        let record = self.live_group_record(group_id)?;
        if record.is_terminal() {
            return Err(EngineError::NotAMember {
                group_id: group_id.clone(),
            });
        }
        let native_unrecoverable = self.epoch_manager.is_unrecoverable(group_id);
        if record.unrecoverable != native_unrecoverable {
            return Err(EngineError::GroupRecoveryUnsettled {
                group_id: group_id.clone(),
            });
        }
        if !record.unrecoverable {
            // A grant cannot authorize replacing a usable local copy. Waiting
            // for its epoch to settle never makes this same grant eligible.
            return Err(EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            });
        }
        if self.leave_in_progress(group_id)?
            || self.disbanding_in_progress(group_id)?
            || self.reinitializing_in_progress(group_id)?
        {
            return Err(EngineError::GroupRecoveryUnsettled {
                group_id: group_id.clone(),
            });
        }
        if message.group_id != *group_id || message.expires_at <= self.wall_clock.now().0 {
            return Err(EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            });
        }
        crate::identity::validate_credential_identity(coordinator.as_slice())?;
        let GroupRecoveryBody::Grant {
            source,
            key_package,
            ..
        } = &message.body
        else {
            return Err(EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            });
        };
        let parsed = self.parse_key_package(key_package)?;
        let (device_hash, group_ciphersuite) = self.with_live_mls_group(group_id, |group| {
            let leaf = group
                .own_leaf_node()
                .ok_or_else(|| EngineError::NotAMember {
                    group_id: group_id.clone(),
                })?;
            let hash: [u8; 32] = Sha256::digest(leaf.signature_key().as_slice()).into();
            Ok((hash, group.ciphersuite()))
        })?;
        let package_hash: [u8; 32] =
            Sha256::digest(parsed.leaf_node().signature_key().as_slice()).into();
        if parsed.ciphersuite() != group_ciphersuite
            || source.device_key_hash != device_hash
            || package_hash != device_hash
            || key_package.protocol_profile != record.protocol_profile
            || crate::identity::validated_member_id_of_leaf(parsed.leaf_node())?
                != *self.identity.self_id()
        {
            return Err(EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            });
        }
        let signed = group_recovery_grant_bytes(
            group_id,
            coordinator,
            &message.request_id,
            message.expires_at,
            source,
            key_package,
        )
        .map_err(EngineError::Peeler)?;
        self.signer_for_ciphersuite(group_ciphersuite)?
            .sign(&signed)
            .map_err(|error| EngineError::Backend(format!("recovery signature: {error:?}")))
    }

    pub fn own_leaf_hash(&self, group_id: &GroupId) -> Result<Vec<u8>, EngineError> {
        self.ensure_group_live(group_id)?;
        let mls_group = self.load_mls_group(group_id)?;
        let leaf = mls_group
            .own_leaf_node()
            .ok_or_else(|| EngineError::Backend("group has no local leaf".into()))?
            .tls_serialize_detached()
            .map_err(|error| EngineError::Serialize(format!("{error:?}")))?;
        Ok(Sha256::digest(leaf).to_vec())
    }
}

/// Retire the `Preparing` member re-sync whose commit `fanout` just became
/// the first durable fanout of, inside the caller's transaction. From here the
/// fanout owns the publication: hydration restores it and confirm or failure
/// settles it.
///
/// The fanout takes ownership only with every Welcome of the commit bound.
/// A Welcome left unsealed is marked failed when the commit confirms, and its
/// device would lose its leaf with nothing to rejoin from, so an incomplete
/// handoff fails and the caller's transaction rolls back. A Welcome withdrawn
/// before binding still counts: bound, it keeps its failed state and the send
/// check rolls the commit back; left out, nothing would.
///
/// Returns the fanout to store. The retired record is what names the commit
/// a member re-sync, so a fanout handed off without the re-sync marker gets
/// it here: after a restart the marker alone makes each send check that the
/// replacement Welcomes can still be delivered.
pub(crate) fn retire_bound_resync_evolution<'a, S: StorageProvider>(
    storage: &S,
    fanout: &'a cgka_traits::transport_adapter::OutboundFanout,
    bound: &[(MessageRecord, UnsealedWelcomeOrigin)],
) -> Result<std::borrow::Cow<'a, cgka_traits::transport_adapter::OutboundFanout>, EngineError> {
    let unchanged = Ok(std::borrow::Cow::Borrowed(fanout));
    let (Some(group_id), Some(origin)) = (fanout.group_id(), fanout.pending_origin_message_id())
    else {
        return unchanged;
    };
    let Some(maintenance) = storage.maintenance_storage() else {
        return unchanged;
    };
    let Some(record) = maintenance
        .list_group_evolutions_for_group(group_id)?
        .into_iter()
        .find(|record| {
            record.phase == GroupEvolutionPhase::Preparing
                && matches!(record.semantic, GroupEvolutionSemantic::ResyncMember { .. })
                && record.signed_message_id.as_ref() == Some(origin)
        })
    else {
        return unchanged;
    };
    let from_origin = |welcome_origin: &UnsealedWelcomeOrigin| matches!(welcome_origin, UnsealedWelcomeOrigin::StagedCommit(id) if id == origin);
    let incomplete = || {
        EngineError::Backend(
            "a member re-sync's first fanout must bind every Welcome of its commit".into(),
        )
    };
    if !bound
        .iter()
        .any(|(_, welcome_origin)| from_origin(welcome_origin))
    {
        return Err(incomplete());
    }
    for message in storage.list_messages_in_states(
        group_id,
        &[
            MessageState::Sent,
            MessageState::Failed,
            MessageState::Processed,
        ],
        record.source_epoch,
    )? {
        if message.epoch != record.source_epoch {
            continue;
        }
        let payload = StoredMessagePayload::decode(&message.payload)
            .map_err(|error| EngineError::Serialize(format!("{error:?}")))?;
        if let StoredMessagePayload::UnsealedWelcome { origin, .. } = &payload
            && from_origin(origin)
        {
            return Err(incomplete());
        }
    }
    let mut fanout = std::borrow::Cow::Borrowed(fanout);
    if !fanout.is_member_resync() {
        fanout
            .to_mut()
            .set_member_resync()
            .map_err(|error| EngineError::Backend(format!("member re-sync fanout: {error}")))?;
    }
    maintenance.delete_group_evolution(&record.id)?;
    Ok(fanout)
}

/// Compensate an evolution whose exact bytes have never left the engine.
/// Hydration may call this only for Preparing; a live send guard also owns a
/// Prepared row until the pending handle is handed to its caller.
#[expect(
    clippy::disallowed_methods,
    reason = "hydration and the pending-commit guard roll a recovery stage back before the group is live"
)]
pub(crate) fn rollback_recovery_stage<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
    evolution_id: &cgka_traits::types::MessageId,
) -> Result<(), EngineError> {
    storage.with_transaction(|storage| {
        let maintenance = storage
            .maintenance_storage()
            .ok_or_else(|| EngineError::Backend("maintenance storage is unavailable".into()))?;
        let evolution = maintenance
            .group_evolution(evolution_id)?
            .ok_or(cgka_traits::storage::StorageError::NotFound)?;
        let mls_gid = openmls::group::GroupId::from_slice(group_id.as_slice());
        let mut group = openmls::group::MlsGroup::load(storage.mls_storage(), &mls_gid)
            .map_err(|error| EngineError::Backend(format!("load: {error:?}")))?
            .ok_or_else(|| EngineError::UnknownGroup(group_id.clone()))?;
        let source_epoch = EpochId(group.epoch().as_u64());
        crate::message_processor::transition_staged_invite_welcomes(
            storage,
            group_id,
            source_epoch,
            None,
            cgka_traits::message::MessageState::Failed,
            cgka_traits::transport::Timestamp(0),
            cgka_traits::ratchet_tree_reference::RATCHET_TREE_CUSTODY_RETENTION_SECS,
        )?;
        if group.pending_commit().is_some() {
            group
                .clear_pending_commit(storage.mls_storage())
                .map_err(|error| EngineError::Backend(format!("clear_pending: {error:?}")))?;
        }
        let mut record = storage.get_group(group_id)?;
        record.epoch = source_epoch;
        record.members = crate::group_lifecycle::marmot_members(&group);
        record.required_capabilities =
            crate::capability_manager::required_capabilities_from_group(&group);
        crate::group_lifecycle::mirror_app_components_into_record(&group, &mut record);
        storage
            .put_group_with_roster(&record, &crate::group_lifecycle::committed_members(&group))?;
        if let Some(message_id) = &evolution.signed_message_id {
            match storage.get_message(message_id) {
                Ok(record) => {
                    let payload =
                        cgka_traits::message::StoredMessagePayload::decode(&record.payload)
                            .map_err(|error| EngineError::Serialize(format!("{error:?}")))?;
                    if let Some(wire) = payload.as_openmls_wire() {
                        let content_id = crate::message_processor::content_dedup_id(&wire.payload);
                        if content_id != *message_id {
                            storage.update_message_state(
                                &content_id,
                                cgka_traits::message::MessageState::Failed,
                            )?;
                        }
                    }
                    storage.update_message_state(
                        message_id,
                        cgka_traits::message::MessageState::Failed,
                    )?;
                }
                Err(cgka_traits::storage::StorageError::NotFound) => {}
                Err(error) => return Err(error.into()),
            }
        }
        maintenance.delete_group_evolution(evolution_id)?;
        Ok(())
    })
}

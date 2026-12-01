//! Durable terminal group-disband workflow.
//!
//! A user request is persisted and gates ordinary work immediately. Commit
//! preparation happens later, after any already-staged publish and the normal
//! bounded convergence gate have completed.

use crate::engine::Engine;
use crate::provider::EngineOpenMlsProvider;
use cgka_traits::app_components::{
    APP_COMPONENTS_COMPONENT_ID, AppComponentData, GROUP_ADMIN_POLICY_COMPONENT_ID,
    GROUP_LIFECYCLE_COMPONENT_ID, GroupLifecycleV1, encode_components_list,
    encode_group_lifecycle_v1,
};
use cgka_traits::engine::SendResult;
use cgka_traits::engine_state::{EpochState, StagedCommitHandle};
use cgka_traits::error::EngineError;
use cgka_traits::message::DeferredMessageMetadata;
use cgka_traits::storage::{
    DisbandCandidate, DisbandFailureReason, DisbandRequest, DisbandRequestStatus, StorageError,
    StorageProvider,
};
use cgka_traits::transport::EncryptedPayload;
use cgka_traits::types::{EpochId, GroupId};
use openmls::messages::proposals::{AppDataUpdateProposal, Proposal};
use openmls::prelude::BasicCredential;
use openmls_traits::OpenMlsProvider as _;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use tls_codec::Serialize as _;

impl<S: StorageProvider> Engine<S> {
    pub(crate) async fn do_enable_group_disbanding(
        &mut self,
        group_id: GroupId,
    ) -> Result<SendResult, EngineError> {
        let mls_group = self.load_mls_group(&group_id)?;
        crate::app_components::require_admin(&mls_group, &group_id, self.identity.self_id())?;

        let mut required = crate::app_components::required_app_components_of_group(&mls_group)?;
        let lifecycle = crate::app_components::lifecycle_of_group(&mls_group)?;
        if required.contains(GROUP_LIFECYCLE_COMPONENT_ID) {
            return match lifecycle {
                Some(GroupLifecycleV1::Active) => Ok(SendResult::NoChange { group_id }),
                Some(GroupLifecycleV1::Disbanded) => Err(EngineError::InvalidTransition(
                    cgka_traits::engine_state::InvalidTransition {
                        from: "Disbanded",
                        to: "EnableDisbanding",
                        reason: "Disbanded is terminal",
                    },
                )),
                None => Err(EngineError::Other(
                    "required lifecycle component has no state".into(),
                )),
            };
        }

        let blockers = crate::app_components::lifecycle_support_blockers(&mls_group)?;
        if !blockers.is_empty() {
            return Err(EngineError::DisbandingUnsupportedMembers {
                group_id,
                members: blockers,
            });
        }

        required.insert(GROUP_LIFECYCLE_COMPONENT_ID);
        let mut updates = vec![AppComponentData {
            component_id: APP_COMPONENTS_COMPONENT_ID,
            data: encode_components_list(&required.ids),
        }];
        if lifecycle.is_none() {
            updates.push(AppComponentData {
                component_id: GROUP_LIFECYCLE_COMPONENT_ID,
                data: encode_group_lifecycle_v1(GroupLifecycleV1::Active),
            });
        }
        self.do_send_enable_disbanding_updates(group_id, updates)
            .await
    }

    /// Persist the irreversible product intent and install its durable send
    /// gate. This deliberately does not stage a Commit.
    pub(crate) fn do_request_disband(
        &mut self,
        group_id: GroupId,
    ) -> Result<SendResult, EngineError> {
        if self.storage.disband_tombstone(&group_id)?.is_some() {
            return Ok(SendResult::NoChange { group_id });
        }
        if let Some(request) = self.storage.disband_request(&group_id)?
            && request.status == DisbandRequestStatus::Pending
        {
            self.schedule_pending_convergence_group(&group_id);
            return Ok(SendResult::DisbandRequested { request });
        }

        let mls_group = self.load_mls_group(&group_id)?;
        let required = crate::app_components::required_app_components_of_group(&mls_group)?;
        if !required.contains(GROUP_LIFECYCLE_COMPONENT_ID)
            || crate::app_components::lifecycle_of_group(&mls_group)?
                != Some(GroupLifecycleV1::Active)
        {
            return Err(EngineError::DisbandingNotEnabled { group_id });
        }
        crate::app_components::require_admin(&mls_group, &group_id, self.identity.self_id())?;

        let request = DisbandRequest {
            group_id: group_id.clone(),
            requested_at_ms: self.wall_clock.now_ms(),
            status: DisbandRequestStatus::Pending,
            last_prepared_epoch: None,
        };
        let preserve_staged_publish = matches!(
            self.epoch_manager.state(&group_id),
            Some(EpochState::PendingPublish(_) | EpochState::Merging(_))
        );
        self.storage.with_transaction(|storage| {
            storage.put_disband_request(&request)?;
            for queued in storage.list_queued_outbound_intents(&group_id)? {
                storage.delete_queued_outbound_intent(&queued.id)?;
            }
            for welcome in storage
                .list_welcomes()?
                .into_iter()
                .filter(|welcome| welcome.group_id == group_id)
            {
                let _ = storage.take_welcome(&welcome.message_id)?;
            }
            if !preserve_staged_publish {
                for fanout in storage.list_outbound_fanouts_for_group(&group_id)? {
                    storage.delete_outbound_fanout(fanout.message_id())?;
                }
                if let Some(maintenance) = storage.maintenance_storage() {
                    maintenance.delete_group_maintenance(&group_id)?;
                    for obligation in
                        maintenance.list_maintenance_obligations_for_group(&group_id)?
                    {
                        maintenance.delete_maintenance_obligation(&obligation.id)?;
                    }
                    for evolution in maintenance.list_group_evolutions_for_group(&group_id)? {
                        maintenance.delete_group_evolution(&evolution.id)?;
                    }
                    for fanout in maintenance.list_transport_fanouts()? {
                        if fanout.group_id.as_ref() == Some(&group_id) {
                            maintenance.delete_transport_fanout(&fanout.id)?;
                        }
                    }
                }
            }
            Ok::<(), StorageError>(())
        })?;
        self.queued_intent_by_message
            .retain(|_, (queued_group, _)| queued_group != &group_id);
        self.queued_intent_by_pending
            .retain(|_, (queued_group, _)| queued_group != &group_id);
        if !preserve_staged_publish {
            self.host_change_by_pending
                .retain(|_, (queued_group, _)| queued_group != &group_id);
        }
        self.drop_self_remove_auto_commit_schedules_for_group(&group_id);
        self.schedule_pending_convergence_group(&group_id);
        Ok(SendResult::DisbandRequested { request })
    }

    pub(crate) fn disband_request_pending(&self, group_id: &GroupId) -> Result<bool, EngineError> {
        Ok(self
            .storage
            .disband_request(group_id)?
            .is_some_and(|request| request.status == DisbandRequestStatus::Pending))
    }

    pub(crate) fn disband_candidate_pending(
        &self,
        group_id: &GroupId,
    ) -> Result<bool, EngineError> {
        Ok(!self.storage.list_disband_candidates(group_id)?.is_empty())
    }

    pub fn disband_request(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<DisbandRequest>, EngineError> {
        Ok(self.storage.disband_request(group_id)?)
    }

    /// Whether outbound group work is gated while a terminal request or
    /// authenticated terminal candidate awaits convergence.
    ///
    /// This deliberately differs from [`Self::disband_request`]: an inbound
    /// disband Commit can make the group non-sendable before this account has a
    /// local request of its own.
    pub fn disbanding_in_progress(&self, group_id: &GroupId) -> Result<bool, EngineError> {
        Ok(self.disband_request_pending(group_id)? || self.disband_candidate_pending(group_id)?)
    }

    /// Account identifiers for leaves that do not yet advertise lifecycle-v1.
    ///
    /// This is an advisory read. The enable commit repeats the same check under
    /// the engine mutation lock so a concurrent roster change remains safe.
    pub fn disbanding_support_blockers(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<cgka_traits::MemberId>, EngineError> {
        self.ensure_group_live(group_id)?;
        if self.storage.disband_tombstone(group_id)?.is_some() {
            return Ok(Vec::new());
        }
        let mls_group = self.load_mls_group(group_id)?;
        crate::app_components::lifecycle_support_blockers(&mls_group)
    }

    pub fn acknowledge_disband_failure(&self, group_id: &GroupId) -> Result<bool, EngineError> {
        let Some(request) = self.storage.disband_request(group_id)? else {
            return Ok(false);
        };
        if !matches!(request.status, DisbandRequestStatus::Failed(_)) {
            return Ok(false);
        }
        self.storage.clear_disband_request(group_id)?;
        Ok(true)
    }

    fn fail_disband_request(
        &self,
        mut request: DisbandRequest,
        reason: DisbandFailureReason,
    ) -> Result<(), EngineError> {
        request.status = DisbandRequestStatus::Failed(reason);
        request.last_prepared_epoch = None;
        self.storage.put_disband_request(&request)?;
        Ok(())
    }

    /// Prepare the pending request against the currently selected active
    /// branch. Returns `None` while another mutation owns the group, while
    /// Unrecoverable is paused, or once a disband candidate is already in its
    /// convergence pass.
    pub(crate) async fn prepare_pending_disband(
        &mut self,
        group_id: &GroupId,
    ) -> Result<Option<SendResult>, EngineError> {
        let Some(mut request) = self.storage.disband_request(group_id)? else {
            return Ok(None);
        };
        if request.status != DisbandRequestStatus::Pending
            || self.disband_candidate_pending(group_id)?
        {
            return Ok(None);
        }
        let Some(state) = self.epoch_manager.state(group_id) else {
            self.fail_disband_request(request, DisbandFailureReason::NoLongerMember)?;
            return Ok(None);
        };
        if matches!(state, EpochState::Unrecoverable(_)) {
            return Ok(None);
        }
        if !matches!(state, EpochState::Stable { .. }) {
            return Ok(None);
        }
        self.resume_unfinished_staging_cleanup(group_id)?;

        let provider = EngineOpenMlsProvider::<S>::new(&self.crypto, self.storage.mls_storage());
        let Some(mut mls_group) = self.load_mls_group_in(provider.storage(), group_id)? else {
            self.fail_disband_request(request, DisbandFailureReason::NoLongerMember)?;
            return Ok(None);
        };
        if crate::app_components::lifecycle_of_group(&mls_group)? != Some(GroupLifecycleV1::Active)
        {
            return Ok(None);
        }
        if crate::app_components::require_admin(&mls_group, group_id, self.identity.self_id())
            .is_err()
        {
            let member = mls_group.members().any(|member| {
                BasicCredential::try_from(member.credential).is_ok_and(|credential| {
                    credential.identity() == self.identity.self_id().as_slice()
                })
            });
            self.fail_disband_request(
                request,
                if member {
                    DisbandFailureReason::NoLongerAdmin
                } else {
                    DisbandFailureReason::NoLongerMember
                },
            )?;
            return Ok(None);
        }

        let source_epoch = EpochId(mls_group.epoch().as_u64());
        // From the tree this disband is staged on, as a canonical apply takes
        // a peer's: the evidence its confirmation's roster and its tombstone
        // carry.
        let former_members = former_members_of(&mls_group);
        let own_leaf = mls_group.own_leaf_index();
        let removals = mls_group
            .members()
            .filter_map(|member| (member.index != own_leaf).then_some(member.index))
            .collect::<Vec<_>>();
        let committer_admin =
            crate::app_components::admin_pubkey_from_member_id(self.identity.self_id())?;
        let proposals = vec![
            Proposal::AppDataUpdate(Box::new(AppDataUpdateProposal::update(
                GROUP_LIFECYCLE_COMPONENT_ID,
                encode_group_lifecycle_v1(GroupLifecycleV1::Disbanded),
            ))),
            Proposal::AppDataUpdate(Box::new(AppDataUpdateProposal::update(
                GROUP_ADMIN_POLICY_COMPONENT_ID,
                crate::app_components::encode_admin_policy(&[committer_admin])?,
            ))),
        ];

        self.epoch_manager.ensure_pending_space()?;
        let guard = self.arm_pending_commit_guard(group_id.clone());
        let context = crate::group_lifecycle::build_group_context_snapshot(&mls_group, &provider)?;
        let commit = self
            .stage_commit_with_app_data_updates(
                &mut mls_group,
                &provider,
                removals,
                Vec::new(),
                proposals,
                "disband",
            )?
            .0;
        let staged = mls_group
            .pending_commit()
            .ok_or_else(|| EngineError::Backend("disband produced no pending commit".into()))?;
        crate::commit_class::authorize_own_staged_commit(
            &mls_group,
            group_id,
            self.identity.self_id(),
            staged,
        )?;
        crate::app_components::validate_admin_leaf_coupling_for_staged_commit(
            &mls_group, group_id, staged,
        )?;
        crate::app_components::validate_app_component_integrity_for_staged_commit(
            &mls_group, group_id, staged,
        )?;
        crate::app_components::validate_current_profile_invariants_for_staged_commit(
            &mls_group, staged, own_leaf,
        )?;
        let commit_bytes = commit
            .tls_serialize_detached()
            .map_err(|error| EngineError::Serialize(format!("{error:?}")))?;
        let wrapped = self
            .peeler
            .wrap_group_message(
                &EncryptedPayload {
                    ciphertext: commit_bytes.clone(),
                    aad: vec![],
                },
                &context,
            )
            .map_err(EngineError::Peeler)?;
        let wrapped = crate::message_processor::route_wrapped_group_message(wrapped, &context);
        let candidate = DisbandCandidate {
            group_id: group_id.clone(),
            source_epoch,
            commit_id: wrapped.id.clone(),
            content_commit_id: crate::message_processor::content_dedup_id(&commit_bytes),
            commit_digest: Sha256::digest(&commit_bytes).into(),
            actor: self.identity.self_id().clone(),
            local_was_committer_leaf: true,
            former_members,
        };
        request.last_prepared_epoch = Some(source_epoch);
        let target_epoch = EpochId(source_epoch.0.saturating_add(1));
        let prepared_pending = self.epoch_manager.prepare_pending(
            group_id.clone(),
            source_epoch,
            target_epoch,
            StagedCommitHandle::from_bytes(group_id.as_slice().to_vec()),
            crate::epoch_manager::PendingKind::Disband,
            self.current_audit_context.clone(),
        )?;
        let pending = prepared_pending.pending_ref();
        // Keep the earlier irreversible Pending request on failure, while
        // publishing no candidate or sent artifact from this failed attempt.
        let content_id = self.storage.with_transaction(|storage| {
            let content_id = self.persist_sent_openmls_message_with_application_stamp(
                &wrapped,
                &commit_bytes,
                group_id,
                source_epoch,
                None,
            )?;
            storage.put_disband_candidate(&candidate)?;
            storage.put_disband_request(&request)?;
            Ok::<_, EngineError>(content_id)
        })?;

        self.invalidate_deferred_peel_candidate_cache(group_id);
        self.epoch_manager.commit_pending(prepared_pending);
        self.track_pending_origin_commit(pending, wrapped.id.clone());
        self.sent_message_ids.insert(wrapped.id.clone());
        self.sent_message_ids.insert(content_id);
        guard.disarm();
        Ok(Some(SendResult::GroupEvolution {
            msg: wrapped,
            welcomes: vec![],
            pending,
        }))
    }

    /// Complete or retry a terminal intent after a frozen convergence pass has
    /// selected and applied canonical state.
    pub(crate) fn settle_disband_after_convergence(
        &mut self,
        group_id: &GroupId,
        accepted_commit_ids: &[String],
        origin_commit_id: Option<&cgka_traits::MessageId>,
    ) -> Result<bool, EngineError> {
        let candidates = self.storage.list_disband_candidates(group_id)?;
        if candidates.is_empty() {
            return Ok(false);
        }

        let provider = EngineOpenMlsProvider::<S>::new(&self.crypto, self.storage.mls_storage());
        let Some(mut mls_group) = self.load_mls_group_in(provider.storage(), group_id)? else {
            if self.storage.disband_tombstone(group_id)?.is_some() {
                return Ok(true);
            }
            return Err(EngineError::UnknownGroup(group_id.clone()));
        };

        if crate::app_components::lifecycle_of_group(&mls_group)?
            != Some(GroupLifecycleV1::Disbanded)
        {
            // An active branch won. The irreversible local request survives,
            // but every epoch-bound terminal candidate is stale.
            self.storage.clear_disband_candidates(group_id)?;
            if let Some(mut request) = self.storage.disband_request(group_id)?
                && request.status == DisbandRequestStatus::Pending
            {
                request.last_prepared_epoch = None;
                self.storage.put_disband_request(&request)?;
                self.schedule_pending_convergence_group(group_id);
            }
            return Ok(false);
        }

        let selected = origin_commit_id
            .and_then(|commit_id| {
                candidates.iter().find(|candidate| {
                    &candidate.commit_id == commit_id || &candidate.content_commit_id == commit_id
                })
            })
            .or_else(|| {
                accepted_commit_ids.iter().rev().find_map(|commit_id_hex| {
                    candidates.iter().find(|candidate| {
                        hex::encode(candidate.commit_id.as_slice()) == *commit_id_hex
                            || hex::encode(candidate.content_commit_id.as_slice()) == *commit_id_hex
                    })
                })
            })
            .or_else(|| {
                let epoch = EpochId(mls_group.epoch().as_u64());
                let mut matching_epoch = candidates
                    .iter()
                    .filter(|candidate| candidate.source_epoch.0.saturating_add(1) == epoch.0);
                let only = matching_epoch.next()?;
                matching_epoch.next().is_none().then_some(only)
            })
            .cloned()
            .ok_or_else(|| {
                EngineError::Backend(
                    "selected Disbanded state has no authenticated candidate evidence".into(),
                )
            })?;
        let epoch = EpochId(mls_group.epoch().as_u64());
        let tombstone = cgka_traits::DisbandTombstone {
            epoch,
            actor: selected.actor.clone(),
            origin_commit_id: Some(selected.commit_id.clone()),
            commit_digest: selected.commit_digest,
            local_was_committer_leaf: selected.local_was_committer_leaf,
            former_members: selected.former_members.clone(),
            // The live `GroupDisbanded` this settle emits reaches the
            // application through a later, non-transactional drain that can
            // drop the whole batch (a failed publish gate, or a crash). Marking
            // here would suppress the one hydration replay that reconciles
            // exactly that loss, so the guard is born unannounced.
            announced: false,
        };

        let retired_deferred_rows = self.storage.with_transaction(
            |storage| -> Result<Vec<DeferredMessageMetadata>, EngineError> {
                storage.put_disband_tombstone(group_id, &tombstone)?;
                let mut group = self.live_group_record_in(storage, group_id)?;
                group.epoch = epoch;
                group.members = tombstone.former_members.clone();
                group.removed = false;
                group.unrecoverable = false;
                group.disbanded = Some(tombstone.clone());
                storage.put_group_with_roster(
                    &group,
                    &cgka_traits::storage::CommittedMembers::of_members(&tombstone.former_members),
                )?;
                storage.clear_disband_request(group_id)?;
                storage.clear_disband_candidates(group_id)?;
                storage.clear_leave_request(group_id)?;
                for queued in storage.list_queued_outbound_intents(group_id)? {
                    storage.delete_queued_outbound_intent(&queued.id)?;
                }
                for fanout in storage.list_outbound_fanouts_for_group(group_id)? {
                    storage.delete_outbound_fanout(fanout.message_id())?;
                }
                for welcome in storage
                    .list_welcomes()?
                    .into_iter()
                    .filter(|welcome| &welcome.group_id == group_id)
                {
                    let _ = storage.take_welcome(&welcome.message_id)?;
                }
                storage.delete_convergence_pass(group_id)?;
                storage.delete_deferred_peel_generation(group_id)?;
                // The generation barrier is gone and the rows it tracked
                // must go with it (see
                // `crate::message_processor::prepare_local_group_termination`).
                // Durably retired on this transaction, not after it: the early
                // return above makes a re-entry after a crash skip this body
                // forever.
                let retired_deferred_rows =
                    crate::message_processor::fail_deferred_peel_rows_in_terminal_group(
                        storage, group_id,
                    )?;
                for snapshot in storage.list_group_snapshots(group_id)? {
                    storage.release_group_snapshot(group_id, &snapshot)?;
                }
                if let Some(maintenance) = storage.maintenance_storage() {
                    maintenance.delete_group_maintenance(group_id)?;
                    for obligation in
                        maintenance.list_maintenance_obligations_for_group(group_id)?
                    {
                        maintenance.delete_maintenance_obligation(&obligation.id)?;
                    }
                    for evolution in maintenance.list_group_evolutions_for_group(group_id)? {
                        maintenance.delete_group_evolution(&evolution.id)?;
                    }
                    for fanout in maintenance.list_transport_fanouts()? {
                        if fanout.group_id.as_ref() == Some(group_id) {
                            maintenance.delete_transport_fanout(&fanout.id)?;
                        }
                    }
                }
                let tx_provider =
                    EngineOpenMlsProvider::<S>::new(&self.crypto, storage.mls_storage());
                mls_group.delete(tx_provider.storage()).map_err(|error| {
                    EngineError::Backend(format!("delete MLS group: {error:?}"))
                })?;
                Ok(retired_deferred_rows)
            },
        )?;
        self.release_retired_deferred_peel_rows(&retired_deferred_rows);

        self.clear_group_runtime_shadow_state(group_id);
        // A disbanded group must be unroutable across restarts too; the
        // durable delete shares the in-memory retain's best-effort policy
        // (the tombstone keeps inbound handling terminal either way).
        let _ = self
            .storage
            .delete_transport_group_routes_for_group(group_id);
        self.epoch_manager.mark_disbanded(group_id, epoch)?;
        self.push_group_state_change(
            group_id,
            epoch,
            Some(tombstone.actor),
            cgka_traits::GroupStateChange::GroupDisbanded,
            tombstone.origin_commit_id,
        );
        Ok(true)
    }
}

/// The members a disbanding commit ends: the distinct accounts of the tree it
/// was staged on, its parent. This is a disband's evidence, and the only
/// source of a disbanded group's committed roster (mdk#3273 B): the commit's
/// candidate and then its tombstone carry it, and the apply or confirmation
/// that merges the disband writes the roster from it, since the merge leaves
/// only the committer in the tree. Never the group record's members.
pub(crate) fn former_members_of(
    parent: &openmls::group::MlsGroup,
) -> Vec<cgka_traits::group::Member> {
    deduplicated_roster(&crate::group_lifecycle::marmot_members(parent))
}

/// The evidence for the roster of a group whose lifecycle is Disbanded at
/// `epoch` and whose disband has not settled: the distinct former-member sets
/// of the candidates that disband from the epoch before, any of which can be
/// the commit that ended it. The settle picks one and writes its tombstone.
pub(crate) fn unsettled_disband_evidence<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
    epoch: EpochId,
) -> Result<Vec<cgka_traits::storage::CommittedMembers>, cgka_traits::storage::StorageError> {
    let mut evidence = Vec::new();
    for candidate in storage.list_disband_candidates(group_id)? {
        if candidate.source_epoch.0.saturating_add(1) != epoch.0 {
            continue;
        }
        let members = cgka_traits::storage::CommittedMembers::of_members(&candidate.former_members);
        if !evidence.contains(&members) {
            evidence.push(members);
        }
    }
    Ok(evidence)
}

pub(crate) fn deduplicated_roster(
    members: &[cgka_traits::group::Member],
) -> Vec<cgka_traits::group::Member> {
    let mut seen = HashSet::new();
    members
        .iter()
        .filter(|member| seen.insert(member.id.clone()))
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canonicalization::ConvergenceStatus;
    use crate::engine::ScheduledSelfRemoveAutoCommit;
    use crate::engine::test_support::{PassthroughPeeler, SeedProofSigner, signing_key};
    use crate::{Engine, EngineBuilder, ManualConvergenceClock};
    use cgka_traits::engine::{
        CgkaEngine, CreateGroupRequest, GroupEvent, GroupStateChange, SendIntent,
    };
    use cgka_traits::engine_state::{EpochState, PendingStateRef};
    use cgka_traits::message::{MessageRecord, MessageState, StoredMessagePayload};
    use cgka_traits::storage::{LeaveRequest, MessageStorage};
    use cgka_traits::transport::{Timestamp, TransportEnvelope, TransportMessage, TransportSource};
    use cgka_traits::types::MessageId;
    use std::sync::Arc;
    use storage_sqlite::SqliteAccountStorage;

    fn test_engine(
        seed: &[u8],
    ) -> (
        Engine<SqliteAccountStorage>,
        SqliteAccountStorage,
        Arc<ManualConvergenceClock>,
    ) {
        let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
        let clock = Arc::new(ManualConvergenceClock::new(1_000, 10_000));
        let key = signing_key(seed);
        let engine = EngineBuilder::new(storage.clone())
            .identity(key.verifying_key().to_bytes().to_vec())
            .account_identity_proof_signer(Arc::new(SeedProofSigner(key)))
            .peeler(Box::new(PassthroughPeeler))
            .convergence_clock(clock.clone())
            .build()
            .unwrap();
        (engine, storage, clock)
    }

    async fn create_solo_current_group(
        engine: &mut Engine<SqliteAccountStorage>,
        name: &str,
    ) -> GroupId {
        let (group_id, created) = engine
            .create_group(CreateGroupRequest {
                name: name.into(),
                description: String::new(),
                members: vec![],
                required_features: vec![],
                app_components: vec![],
                initial_admins: vec![],
            })
            .await
            .unwrap();
        assert!(matches!(created, SendResult::FoundingGroupCreated { .. }));
        engine.drain_events();
        group_id
    }

    fn seed_deferred_peel_row(
        engine: &mut Engine<SqliteAccountStorage>,
        storage: &SqliteAccountStorage,
        group_id: &GroupId,
        msg_id: MessageId,
        payload_len: usize,
    ) -> usize {
        let raw = TransportMessage {
            id: msg_id.clone(),
            payload: vec![0xaa; payload_len],
            timestamp: Timestamp(0),
            causal_deps: vec![],
            source: TransportSource("test".into()),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: group_id.as_slice().to_vec(),
            },
        };
        let encoded = StoredMessagePayload::RawTransport(raw).encode().unwrap();
        let encoded_len = encoded.len();
        let record = MessageRecord {
            id: msg_id.clone(),
            group_id: group_id.clone(),
            epoch: EpochId(9),
            state: MessageState::PeelDeferred,
            payload: encoded,
            deferred_peel: None,
        };
        storage.put_message(&record).unwrap();
        engine.ensure_peel_deferred_usage_initialized().unwrap();
        engine.note_peel_deferred_row_persisted(group_id, &msg_id, encoded_len);
        encoded_len
    }

    fn populate_shadow_state_for_group(
        engine: &mut Engine<SqliteAccountStorage>,
        storage: &SqliteAccountStorage,
        group_id: &GroupId,
        tag: u8,
        deferred_bytes: usize,
    ) -> usize {
        // Ensure `mls_group_cache` is warm for the group.
        let _ = engine.load_mls_group(group_id).unwrap();
        engine.route_backfill_pending.insert(group_id.clone());
        engine.pending_convergence_groups.insert(group_id.clone());
        engine.pending_confirmation_replays.insert(group_id.clone());
        engine.leaving_groups.insert(group_id.clone());
        engine.leave_requests.insert(
            group_id.clone(),
            LeaveRequest {
                group_id: group_id.clone(),
                requested_at_ms: 42,
                last_proposed_epoch: Some(EpochId(0)),
                blocked: None,
            },
        );
        engine.valid_proposal_groups.insert(group_id.clone());
        let schedule_id = MessageId::new(vec![tag, 0x10]);
        engine.scheduled_self_remove_auto_commits.insert(
            schedule_id.clone(),
            ScheduledSelfRemoveAutoCommit {
                group_id: group_id.clone(),
                proposal_id: schedule_id,
                source_epoch: EpochId(0),
                due_at_ms: 500,
            },
        );
        let tracked_deferred_bytes = seed_deferred_peel_row(
            engine,
            storage,
            group_id,
            MessageId::new(vec![tag, 0x20]),
            deferred_bytes,
        );
        engine.engine_metrics.note_applied_selection(
            group_id,
            ConvergenceStatus::Settled,
            0,
            1,
            &format!("branch-{tag}"),
            1_000,
        );
        let msg_key = MessageId::new(vec![tag, 0x30]);
        let intent_id = MessageId::new(vec![tag, 0x31]);
        engine
            .queued_intent_by_message
            .insert(msg_key, (group_id.clone(), intent_id.clone()));
        let pending_ref = PendingStateRef::new(u64::from(tag) * 100 + 1);
        engine
            .queued_intent_by_pending
            .insert(pending_ref, (group_id.clone(), intent_id));
        engine.host_change_by_pending.insert(
            PendingStateRef::new(u64::from(tag) * 100 + 2),
            (group_id.clone(), "update_group_data"),
        );
        engine
            .unfinished_staging_cleanups
            .record(group_id.clone(), vec![]);
        engine.canonical_replays.insert(
            group_id.clone(),
            crate::openmls_projection::CanonicalReplay::test_placeholder(storage, group_id),
        );
        engine.peel_replays.insert(
            group_id.clone(),
            crate::openmls_projection::PeelReplay::test_placeholder(storage, group_id),
        );
        tracked_deferred_bytes
    }

    #[tokio::test]
    async fn disband_settlement_clears_group_runtime_shadow_state_without_touching_sibling_groups()
    {
        let (mut engine, storage, clock) = test_engine(b"disband-shadow-state");
        let disbanded_group = create_solo_current_group(&mut engine, "disbanded").await;
        let sibling_group = create_solo_current_group(&mut engine, "sibling").await;

        engine
            .send(SendIntent::Disband {
                group_id: disbanded_group.clone(),
            })
            .await
            .unwrap();
        let prepared = engine.advance_convergence(&disbanded_group).await.unwrap();
        let pending = match prepared.as_slice() {
            [SendResult::GroupEvolution { pending, .. }] => *pending,
            other => panic!("expected one prepared disband commit, got {other:?}"),
        };
        engine.confirm_published(pending).await.unwrap();
        engine.drain_events();

        // Populate every shadow map on both groups right before convergence settles the disband.
        let disbanded_deferred_bytes =
            populate_shadow_state_for_group(&mut engine, &storage, &disbanded_group, 1, 128);
        let sibling_deferred_bytes =
            populate_shadow_state_for_group(&mut engine, &storage, &sibling_group, 2, 256);
        assert!(
            engine
                .unfinished_staging_cleanups
                .pending_refs(&disbanded_group)
                .is_some()
        );
        assert!(engine.canonical_replays.contains_key(&disbanded_group));
        assert!(engine.peel_replays.contains_key(&disbanded_group));
        assert!(
            engine
                .unfinished_staging_cleanups
                .pending_refs(&sibling_group)
                .is_some()
        );
        assert!(engine.canonical_replays.contains_key(&sibling_group));
        assert!(engine.peel_replays.contains_key(&sibling_group));
        assert_eq!(
            engine.deferred_peel_account.tracked_bytes(),
            disbanded_deferred_bytes + sibling_deferred_bytes
        );

        assert!(
            engine
                .advance_convergence(&disbanded_group)
                .await
                .unwrap()
                .is_empty()
        );
        clock.advance_ms(1_000);
        assert!(
            engine
                .advance_convergence(&disbanded_group)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(matches!(
            engine.epoch_state(&disbanded_group),
            Some(EpochState::Disbanded(_))
        ));

        // Disband settlement event must still be delivered (events_buf not cleared).
        let events = engine.drain_events();
        assert!(events.iter().any(|event| matches!(
            event,
            GroupEvent::GroupStateChanged {
                group_id,
                change: GroupStateChange::GroupDisbanded,
                ..
            } if group_id == &disbanded_group
        )));

        // Deferred-peel account bytes for disbanded_group were retired before removing deferred_peel.
        assert_eq!(
            engine.deferred_peel_account.tracked_bytes(),
            sibling_deferred_bytes,
            "disband settlement must release deferred-peel account bytes before clearing deferred_peel"
        );

        // Every runtime shadow entry for disbanded_group must be cleared.
        assert!(!engine.mls_group_cache.contains_group(&disbanded_group));
        assert!(
            !engine
                .transport_group_id_index
                .values()
                .any(|mapped| mapped == &disbanded_group)
        );
        assert!(!engine.route_backfill_pending.contains(&disbanded_group));
        assert!(!engine.pending_convergence_groups.contains(&disbanded_group));
        assert!(
            !engine
                .pending_confirmation_replays
                .contains(&disbanded_group)
        );
        assert!(
            engine
                .unfinished_staging_cleanups
                .pending_refs(&disbanded_group)
                .is_none()
        );
        assert!(!engine.leaving_groups.contains(&disbanded_group));
        assert!(!engine.leave_requests.contains_key(&disbanded_group));
        assert!(!engine.valid_proposal_groups.contains(&disbanded_group));
        assert!(
            !engine
                .scheduled_self_remove_auto_commits
                .values()
                .any(|entry| entry.group_id == disbanded_group)
        );
        assert!(!engine.deferred_peel.contains_key(&disbanded_group));
        assert!(!engine.canonical_replays.contains_key(&disbanded_group));
        assert!(!engine.peel_replays.contains_key(&disbanded_group));
        assert!(!engine.engine_metrics.has_group_state(&disbanded_group));
        assert!(
            !engine
                .queued_intent_by_message
                .values()
                .any(|(group, _)| group == &disbanded_group)
        );
        assert!(
            !engine
                .queued_intent_by_pending
                .values()
                .any(|(group, _)| group == &disbanded_group)
        );
        assert!(
            !engine
                .host_change_by_pending
                .values()
                .any(|(group, _)| group == &disbanded_group)
        );

        // Sibling group's shadow state must remain untouched.
        assert!(engine.mls_group_cache.contains_group(&sibling_group));
        assert!(
            engine
                .transport_group_id_index
                .values()
                .any(|mapped| mapped == &sibling_group)
        );
        assert!(engine.route_backfill_pending.contains(&sibling_group));
        assert!(engine.pending_convergence_groups.contains(&sibling_group));
        assert!(engine.pending_confirmation_replays.contains(&sibling_group));
        assert!(
            engine
                .unfinished_staging_cleanups
                .pending_refs(&sibling_group)
                .is_some()
        );
        assert!(engine.leaving_groups.contains(&sibling_group));
        assert!(engine.leave_requests.contains_key(&sibling_group));
        assert!(engine.valid_proposal_groups.contains(&sibling_group));
        assert!(
            engine
                .scheduled_self_remove_auto_commits
                .values()
                .any(|entry| entry.group_id == sibling_group)
        );
        assert!(engine.deferred_peel.contains_key(&sibling_group));
        assert!(engine.canonical_replays.contains_key(&sibling_group));
        assert!(engine.peel_replays.contains_key(&sibling_group));
        assert!(engine.engine_metrics.has_group_state(&sibling_group));
        assert!(
            engine
                .queued_intent_by_message
                .values()
                .any(|(group, _)| group == &sibling_group)
        );
        assert!(
            engine
                .queued_intent_by_pending
                .values()
                .any(|(group, _)| group == &sibling_group)
        );
        assert!(
            engine
                .host_change_by_pending
                .values()
                .any(|(group, _)| group == &sibling_group)
        );
    }

    #[tokio::test]
    async fn disband_request_and_local_termination_clear_stale_shadow_entries() {
        let (mut engine, _storage, _clock) = test_engine(b"disband-request-termination");
        let group_unblocked = create_solo_current_group(&mut engine, "unblocked").await;
        let group_staged = create_solo_current_group(&mut engine, "staged").await;
        let group_terminated = create_solo_current_group(&mut engine, "terminated").await;
        let sibling_group = create_solo_current_group(&mut engine, "sibling").await;

        // 1. do_request_disband with !preserve_staged_publish clears host_change_by_pending
        //    while keeping unfinished_staging_cleanups for prepare_pending_disband.
        engine.host_change_by_pending.insert(
            PendingStateRef::new(901),
            (group_unblocked.clone(), "update_group_data"),
        );
        engine.host_change_by_pending.insert(
            PendingStateRef::new(902),
            (sibling_group.clone(), "update_group_data"),
        );
        engine
            .unfinished_staging_cleanups
            .record(group_unblocked.clone(), vec![]);
        engine.do_request_disband(group_unblocked.clone()).unwrap();
        assert!(
            !engine
                .host_change_by_pending
                .values()
                .any(|(group, _)| group == &group_unblocked),
            "disband request must drop stale host_change_by_pending when no publish is preserved"
        );
        assert!(
            engine
                .unfinished_staging_cleanups
                .pending_refs(&group_unblocked)
                .is_some(),
            "disband request must keep unfinished_staging_cleanups for prepare_pending_disband"
        );
        assert!(
            engine
                .host_change_by_pending
                .values()
                .any(|(group, _)| group == &sibling_group)
        );

        // 2. do_request_disband with preserve_staged_publish keeps the live staged PendingPublish's host change.
        let staged = engine
            .send_host_change_with_audit_context(
                SendIntent::UpdateGroupData {
                    group_id: group_staged.clone(),
                    name: Some("in-flight".into()),
                    description: None,
                },
                None,
            )
            .await
            .unwrap();
        let staged_pending = match staged {
            SendResult::GroupEvolution { pending, .. } => pending,
            other => panic!("expected GroupEvolution, got {other:?}"),
        };
        assert!(engine.host_change_by_pending.contains_key(&staged_pending));
        engine.do_request_disband(group_staged.clone()).unwrap();
        assert!(
            engine.host_change_by_pending.contains_key(&staged_pending),
            "preserved staged publish must retain its host_change_by_pending entry"
        );

        // 3. finish_local_group_termination clears valid_proposal_groups and queue/host-change maps
        //    while preserving transport routes and cached MLS group state for potential restoration.
        let _ = engine.load_mls_group(&group_terminated).unwrap();
        engine
            .valid_proposal_groups
            .insert(group_terminated.clone());
        engine.valid_proposal_groups.insert(sibling_group.clone());
        engine.queued_intent_by_message.insert(
            MessageId::new(vec![0x71]),
            (group_terminated.clone(), MessageId::new(vec![0x72])),
        );
        engine.queued_intent_by_pending.insert(
            PendingStateRef::new(903),
            (group_terminated.clone(), MessageId::new(vec![0x73])),
        );
        engine.host_change_by_pending.insert(
            PendingStateRef::new(904),
            (group_terminated.clone(), "update_group_data"),
        );

        engine
            .discard_queued_outbound_intents_with_termination(&group_terminated, true)
            .unwrap();

        assert!(!engine.valid_proposal_groups.contains(&group_terminated));
        assert!(
            !engine
                .queued_intent_by_message
                .values()
                .any(|(group, _)| group == &group_terminated)
        );
        assert!(
            !engine
                .queued_intent_by_pending
                .values()
                .any(|(group, _)| group == &group_terminated)
        );
        assert!(
            !engine
                .host_change_by_pending
                .values()
                .any(|(group, _)| group == &group_terminated)
        );
        assert!(engine.valid_proposal_groups.contains(&sibling_group));
        assert!(
            engine.mls_group_cache.contains_group(&group_terminated),
            "terminated copy may still restore on a rival branch"
        );
        assert!(
            engine
                .transport_group_id_index
                .values()
                .any(|mapped| mapped == &group_terminated),
            "terminated copy keeps its route index for rival-branch convergence"
        );
    }
}

//! Publish-confirm and publish-failed paths for `CgkaEngine`.
//!
//! Together with `EpochManager::confirm_publish` / `rollback_publish`,
//! these implement publish-before-apply: the staged commit only lands on
//! local MLS state once the application reports the transport succeeded.
//!
//! ### Confirm flow
//! 1. Load `MlsGroup`. The pending commit is still attached.
//! 2. If a pending commit exists: check the profile of each leaf the staged
//!    commit's `add_proposals` add, then `merge_pending_commit`.
//! 3. Check the own leaf and refresh the Marmot record (epoch + members
//!    + RequiredCapabilities derived from post-merge group context).
//! 4. Hand off to `EpochManager::confirm_publish` for the state-machine
//!    bookkeeping. Emit the event.
//!
//! ### Fail flow
//! 1. Load `MlsGroup`. The pending commit is still attached.
//! 2. If a pending commit exists: `clear_pending_commit` discards it.
//! 3. Marmot record: nothing to rewind, because the
//!    send paths defer all such writes to confirm.
//! 4. Hand off to `EpochManager::rollback_publish` for the state-machine
//!    bookkeeping.
//!
//! ### Founding `create_group`
//! Current-profile founding creation is completed atomically in
//! `group_lifecycle::do_create_group` and never enters these confirm/fail
//! paths. The temporary explicit-legacy path still does: a solo legacy create
//! has no pending commit, so confirm + fail are state-machine-only at epoch 0.

use crate::capability_manager::required_capabilities_from_group;
use crate::engine::Engine;
use crate::epoch_manager::{PendingPublication, PreparedPendingPublish};
use crate::provider::EngineOpenMlsProvider;
use crate::queued_intent_refusal::QueuedIntentRetirement;
use cgka_traits::OutboundFanout;
use cgka_traits::engine::GroupEvent;
use cgka_traits::engine_state::{EpochState, PendingStateRef};
use cgka_traits::error::EngineError;
use cgka_traits::group_context::GroupContextSnapshot;
use cgka_traits::message::{MessageState, StoredMessagePayload, UnsealedWelcomeOrigin};
use cgka_traits::storage::{
    ChangeNotDelivered, ChangeOrigin, QueuedOutboundIntent, StorageProvider,
};
use cgka_traits::transport::{EncryptedPayload, TransportEnvelope, TransportMessage};
use cgka_traits::types::{EpochId, GroupId};
use openmls::group::MlsGroup;
use openmls_traits::OpenMlsProvider as _;

/// Which pass of a commit's publication rolls it back (mdk#2332).
///
/// A rollback that resolves a change whose caller was already given an
/// unresolved result writes a durable not-delivered record. A queued intent
/// always was (it returned `Queued`). A host's direct change was only when
/// the call that staged it returned before the rollback: inside that call,
/// the caller gets the rollback as the call's own error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RollbackPass {
    /// The pass inside the call that staged the commit.
    Staging,
    /// Any later pass: a retry, a wake, or a resume after a restart.
    Later,
}

/// How a fanout rollback reports a host's direct change (mdk#2332).
#[derive(Clone, Copy, Debug)]
pub(crate) struct DirectChangeRollback {
    pub(crate) pass: RollbackPass,
    /// Stable name of why, which the record and event carry.
    pub(crate) reason: &'static str,
}

pub(crate) enum EvolutionCommit {
    AppData,
    Upgrade,
    SelfUpdate,
}

impl<S: StorageProvider> Engine<S> {
    pub(crate) fn require_stable_epoch(
        &self,
        group_id: &GroupId,
        to: &'static str,
        reason: &'static str,
    ) -> Result<(), EngineError> {
        if let Some(state) = self.epoch_manager.state(group_id)
            && !matches!(state, EpochState::Stable { .. })
        {
            return Err(EngineError::InvalidTransition(
                cgka_traits::engine_state::InvalidTransition {
                    from: state.name(),
                    to,
                    reason,
                },
            ));
        }
        Ok(())
    }

    pub(crate) fn prepare_commit_publication(
        &mut self,
        group_id: &GroupId,
        source_epoch: EpochId,
        kind: crate::epoch_manager::PendingKind,
    ) -> Result<PreparedPendingPublish, EngineError> {
        self.epoch_manager.prepare_pending(
            group_id.clone(),
            source_epoch,
            EpochId(source_epoch.0.saturating_add(1)),
            kind,
            self.current_audit_context.clone(),
        )
    }

    pub(crate) fn wrap_commit_bytes(
        &self,
        ciphertext: Vec<u8>,
        ctx: &GroupContextSnapshot,
    ) -> Result<(TransportMessage, Vec<u8>), EngineError> {
        let payload = EncryptedPayload {
            ciphertext,
            aad: Vec::new(),
        };
        let wrapped = self
            .peeler
            .wrap_group_message(&payload, ctx)
            .map_err(EngineError::Peeler)?;
        Ok((wrapped, payload.ciphertext))
    }

    pub(crate) fn wrap_evolution_commit(
        &self,
        group: &MlsGroup,
        group_id: &GroupId,
        commit: &impl tls_codec::Serialize,
        ctx: &GroupContextSnapshot,
        kind: EvolutionCommit,
    ) -> Result<(TransportMessage, Vec<u8>), EngineError> {
        let staged = group.pending_commit().ok_or_else(|| {
            EngineError::Backend(
                match kind {
                    EvolutionCommit::Upgrade => "upgrade produced no pending commit",
                    EvolutionCommit::AppData => "app data update produced no pending commit",
                    EvolutionCommit::SelfUpdate => "self update produced no pending commit",
                }
                .into(),
            )
        })?;
        self.validate_own_commit(group, group_id, staged)?;
        let bytes = commit
            .tls_serialize_detached()
            .map_err(|e| EngineError::Serialize(format!("{e:?}")))?;
        let (mut wrapped, bytes) = self.wrap_commit_bytes(bytes, ctx)?;
        if matches!(kind, EvolutionCommit::SelfUpdate) {
            wrapped = crate::message_processor::route_wrapped_group_message(wrapped, ctx);
        } else {
            wrapped.envelope = TransportEnvelope::GroupMessage {
                transport_group_id: ctx
                    .transport_group_id()
                    .unwrap_or(group_id.as_slice())
                    .to_vec(),
            };
        }
        Ok((wrapped, bytes))
    }

    pub(crate) fn do_confirm_published(
        &mut self,
        pending: PendingStateRef,
    ) -> Result<GroupEvent, EngineError> {
        self.do_confirm_published_with_fanout(pending, None, false)
    }

    pub(crate) fn do_confirm_published_with_fanout(
        &mut self,
        pending: PendingStateRef,
        mut fanout: Option<&mut OutboundFanout>,
        retire_fanout: bool,
    ) -> Result<GroupEvent, EngineError> {
        let confirmed_fanout = fanout
            .as_deref()
            .map(|fanout| {
                if fanout.pending_ref() != Some(pending) || fanout.outcome().accepted_targets == 0 {
                    return Err(EngineError::Other(
                        "fanout does not contain an accepted matching pending publish".into(),
                    ));
                }
                let mut confirmed = fanout.clone();
                confirmed.mark_mls_confirmed().map_err(|_| {
                    EngineError::Other("fanout MLS confirmation transition failed".into())
                })?;
                if retire_fanout
                    && (!confirmed.outcome().fanout_complete
                        || !confirmed.pending_post_confirmation_welcomes().is_empty()
                        || confirmed.application_message().is_some())
                {
                    return Err(EngineError::Other(
                        "cannot retire an unsettled fanout during publish confirmation".into(),
                    ));
                }
                Ok(confirmed)
            })
            .transpose()?;
        // Read the bookkeeping a successful confirm needs BEFORE any mutation
        // and without consuming the entry: the MlsGroup load and the durable
        // transaction below have to succeed before the in-memory state-machine
        // transition burns the slot. `audit_context` is the originating
        // operation's; the engine's ambient context has cleared by now (this is
        // a later publish-confirm call), so it is re-attached explicitly.
        let PendingPublication {
            group_id,
            kind,
            audit_context,
            origin_commit: origin_commit_id,
            queued_intent,
            ..
        } = self
            .epoch_manager
            .publication(pending)
            .ok_or(EngineError::UnknownPending)?
            .clone();

        let mut mls_group = self.load_mls_group(&group_id)?;
        let has_pending_commit = mls_group.pending_commit().is_some();
        let sibling_context = if has_pending_commit {
            self.sibling_self_removal_context(&group_id)?
        } else {
            None
        };
        let self_removed_slots = mls_group
            .pending_commit()
            .map(|staged| {
                sibling_context
                    .as_ref()
                    .map(|context| context.proposal_slots(&mls_group, staged.queued_proposals()))
                    .unwrap_or_default()
            })
            .unwrap_or_default();
        let previous_membership = self.canonical_membership_snapshot(&group_id)?;
        let activity_before =
            crate::openmls_projection::group_activity::GroupActivitySnapshot::capture(&mls_group);
        let (additions, leavers) = if let Some(staged) = mls_group.pending_commit() {
            (
                crate::openmls_projection::group_activity::staged_additions(staged)
                    .map_err(|error| EngineError::Backend(error.to_string()))?,
                crate::openmls_projection::group_activity::staged_leavers(&mls_group, staged),
            )
        } else {
            (Vec::new(), Vec::new())
        };

        // One durable transaction for the plain-row writes this confirm performs
        // — merge the staged commit, mirror the Marmot record, and mark the
        // origin commit `Processed`. If the
        // backend is locked (`SQLITE_BUSY`) anywhere in here, the whole unit
        // rolls back and the typed transient error propagates *before* the
        // in-memory state-machine transition below. The pending entry is left
        // intact, so a retried `confirm_published` re-runs cleanly: the merge is
        // guarded by the still-attached staged commit, and every other write is
        // idempotent. This is the fix for the prior orphan, where the
        // `Processed` write ran AFTER the slot was consumed and a lock there
        // left an unrecoverable `UnknownPending` on retry.
        let mut membership_effects = None;
        // The merge leaves a disband's committer alone in the tree, and
        // suspends a ReInit group (`Inactive`). Their committed roster is the
        // pre-merge members, captured before the merge (`former_members_of`).
        let disband_roster = (matches!(
            kind,
            crate::epoch_manager::PendingKind::Disband | crate::epoch_manager::PendingKind::ReInit
        ) && has_pending_commit)
            .then(|| {
                cgka_traits::storage::CommittedMembers::of_members(
                    &crate::disband::former_members_of(&mls_group),
                )
            });
        let mut indexed_route = None;
        self.storage
            .with_transaction(|storage| -> Result<(), EngineError> {
                let mut own_commit_stamp = None;
                let mut sibling_slots = Vec::new();
                let mut leaf_snapshot_before = None;
                let mut roster_before = None;
                let mut removed_leaf_indices = std::collections::BTreeSet::new();
                let mut authored_non_self_update_mutation = false;
                if has_pending_commit {
                    let mut pre_record = self.live_group_record_in(storage, &group_id)?;
                    // `staged` borrows `mls_group`; scope it so the subsequent
                    // `merge_pending_commit` can take `&mut mls_group`.
                    let self_removed = {
                        let staged = mls_group
                            .pending_commit()
                            .expect("pending commit presence checked above");
                        leaf_snapshot_before = Some(crate::reinit::snapshot_leaf_keys(&mls_group));
                        removed_leaf_indices = crate::reinit::staged_removed_leaf_indices(staged);
                        let self_removed = staged.self_removed();
                        // Record every confirmed non-`SelfUpdate` own commit
                        // (including `ReInit`/`Disband`, which may lose
                        // convergence and leave the original group usable).
                        if kind != crate::epoch_manager::PendingKind::CreateGroup && !self_removed {
                            let class = crate::commit_class::classify_staged_commit(
                                &mls_group,
                                staged,
                                Some(mls_group.own_leaf_index()),
                            )?;
                            authored_non_self_update_mutation =
                                class != crate::commit_class::CommitClass::SelfUpdate;
                        }
                        crate::capability_manager::check_added_leaf_profiles(
                            pre_record.protocol_profile,
                            staged,
                        )?;
                        let is_sibling_recovery_commit = match origin_commit_id.as_ref() {
                            Some(id) => {
                                Self::is_sibling_recovery_commit_in(storage, &group_id, id)?
                            }
                            None => false,
                        };
                        if kind == crate::epoch_manager::PendingKind::GroupEvolution
                            && !is_sibling_recovery_commit
                        {
                            sibling_slots = self.sibling_slots_added(storage, &group_id, staged);
                        }
                        // Capture the convergence ordering stamp while the
                        // staged commit is still attached: stored convergence
                        // cannot re-derive priority or consumed proposal refs
                        // from the wire bytes later (MLS refuses to process
                        // own commits), so this is the only durable source.
                        own_commit_stamp = Some(crate::openmls_projection::own_commit_stamp(
                            &mls_group,
                            staged,
                            self.identity.self_id().clone(),
                        )?);
                        if let (Some(stamp), Some(message_id)) =
                            (own_commit_stamp.as_mut(), origin_commit_id.as_ref())
                        {
                            stamp.checkpoint_id =
                                Some(crate::openmls_projection::own_commit_checkpoint_id(
                                    storage, message_id,
                                )?);
                        }
                        self_removed
                    };
                    let source_epoch = EpochId(mls_group.epoch().as_u64());
                    crate::openmls_projection::mark_consumed_proposal_records_processed(
                        storage,
                        &self.crypto,
                        &mut mls_group,
                        &group_id,
                        source_epoch,
                        &own_commit_stamp
                            .as_ref()
                            .expect("pending commit produced a stamp")
                            .consumed_proposal_refs,
                    )?;
                    // Existing-group invites retain exact, non-deliverable
                    // Welcome artifacts while the Add commit is merely staged.
                    // Promote only artifacts owned by this exact commit in the
                    // transaction that makes its membership canonical.
                    if kind == crate::epoch_manager::PendingKind::GroupEvolution
                        && let Some(origin_commit_id) = origin_commit_id.as_ref()
                    {
                        crate::message_processor::transition_staged_invite_welcomes(
                            storage,
                            &group_id,
                            source_epoch,
                            Some(origin_commit_id),
                            MessageState::Sent,
                            self.wall_clock.now(),
                            self.ratchet_tree_custody_policy.retention_secs,
                        )?;
                    }
                    // Capture the leaving pre-commit epoch anchor inside this
                    // transaction before merging. Some staging paths (such as
                    // SelfRemove auto-commits) pre-project the target epoch onto
                    // `cgka_groups` before confirm; align the record with
                    // `source_epoch` before snapping so the anchor carries
                    // matching pre-merge state (the final post-merge record is
                    // written below in this same transaction). On SQLite,
                    // `create_group_state_snapshot` skips the row rewrite when
                    // the leaving state is byte-identical to the existing
                    // anchor, while refreshing immediately whenever ratchets,
                    // pending proposals, or ReInit offers changed during
                    // `source_epoch`.
                    if pre_record.epoch != source_epoch {
                        pre_record.epoch = source_epoch;
                        pre_record.members = crate::group_lifecycle::marmot_members(&mls_group);
                        storage.put_group_keeping_roster(&pre_record)?;
                    }
                    self.retain_current_epoch_snapshot_on_storage(
                        storage,
                        &group_id,
                        source_epoch,
                    )?;
                    let tx_provider =
                        EngineOpenMlsProvider::<S>::new(&self.crypto, storage.mls_storage());
                    roster_before = crate::device_roster_departures::capture(&mls_group)?;
                    mls_group
                        .merge_pending_commit(&tx_provider)
                        .map_err(|e| EngineError::Backend(format!("merge_pending: {e:?}")))?;
                    if self_removed && kind != crate::epoch_manager::PendingKind::ReInit {
                        crate::reinit::delete_local_reinit_offers_for_group(storage, &group_id)?;
                    }
                    crate::ratchet_tree_custody::on_canonical_commit_applied(
                        storage,
                        &group_id,
                        mls_group.own_leaf_index().u32(),
                        &mls_group,
                        self.wall_clock.now().0,
                    )?;
                    crate::app_components::validate_current_profile_group_invariants(&mls_group)?;
                    crate::roster_tag_keys::record_roster_tag_keys(
                        storage,
                        &group_id,
                        &mls_group,
                        self.wall_clock.now(),
                    )?;
                    // This device owes each sibling the Commit added the
                    // group's history (mdk#2628 D76), recorded with the
                    // membership that owes it.
                    if !sibling_slots.is_empty()
                        && let Some(sibling_adds) = storage.sibling_add_storage()
                    {
                        sibling_adds.record_sibling_adds(
                            &group_id,
                            &sibling_slots,
                            self.wall_clock.now().0,
                        )?;
                    }
                    if let Some(stamp) = own_commit_stamp.as_mut() {
                        stamp.resulting_epoch_authenticator = Some(
                            crate::openmls_projection::own_commit_post_merge_epoch_authenticator(
                                &mls_group,
                            ),
                        );
                    }
                    if authored_non_self_update_mutation {
                        storage.put_group_authored_mutation(&group_id, Some(true))?;
                        Self::invalidate_sibling_recovery_probe_baseline_in(storage, &group_id)?;
                    }
                }

                // Now the MLS group is at the new epoch. Mirror the Marmot
                // record (epoch + members + RequiredCapabilities + app-component
                // state) and refresh the self-cache (commits can rotate own leaf
                // via force_self_update). The record is always written at create
                // time (group_lifecycle::do_create_group), so propagate a read
                // failure here rather than swallowing it: a transient backend
                // error must roll back the whole transaction and stay retryable,
                // never commit the merge + `Processed` write with a stale record.
                let mut g = self.live_group_record_in(storage, &group_id)?;
                if let Some(commit_id) = origin_commit_id.as_ref() {
                    crate::device_roster_departures::apply(
                        &mut g,
                        roster_before,
                        &mls_group,
                        commit_id,
                    )?;
                }
                g.self_removed_sibling_slots
                    .extend(self_removed_slots.iter().copied());
                if !g.self_removed_sibling_slots.is_empty()
                    && let Some(context) = sibling_context.as_ref()
                {
                    context.clear_present(&mls_group, &mut g);
                }
                g.epoch = EpochId(mls_group.epoch().as_u64());
                let is_terminal_pending = matches!(
                    kind,
                    crate::epoch_manager::PendingKind::Disband
                        | crate::epoch_manager::PendingKind::ReInit
                );
                if !is_terminal_pending {
                    g.members = crate::group_lifecycle::marmot_members(&mls_group);
                    if let Some(before) = leaf_snapshot_before.as_ref() {
                        let resulting_epoch = g.epoch;
                        crate::reinit::apply_commit_incarnations_and_evict_offers(
                            &mut g,
                            before,
                            &removed_leaf_indices,
                            &mls_group,
                            resulting_epoch,
                        );
                    } else if kind == crate::epoch_manager::PendingKind::CreateGroup {
                        g.leaf_incarnations =
                            crate::reinit::init_group_leaf_incarnations(&mls_group, g.epoch);
                    }
                }
                g.required_capabilities = required_capabilities_from_group(&mls_group);
                crate::group_lifecycle::mirror_app_components_into_record(&mls_group, &mut g);
                if !is_terminal_pending {
                    storage.put_group_with_roster(
                        &g,
                        &cgka_traits::storage::CommittedMembers::of_members(&g.members),
                    )?;
                } else if let Some(roster) = disband_roster.as_ref() {
                    storage.put_group_with_roster(&g, roster)?;
                } else {
                    // Nothing was merged here, so the roster already holds
                    // whatever merged this disband/reinit.
                    storage.put_group_keeping_roster(&g)?;
                }
                if kind == crate::epoch_manager::PendingKind::CreateGroup {
                    storage.put_invitation_admission(
                        &group_id,
                        Some(&cgka_traits::group::InvitationAdmission {
                            generation: self.local_invitation_generation(&mls_group)?,
                            created_locally: true,
                            via_welcome: None,
                        }),
                    )?;
                    storage.put_group_authored_mutation(&group_id, Some(false))?;
                }
                crate::capability_manager::check_own_leaf(
                    &mls_group,
                    self.identity.self_id(),
                    mls_group.ciphersuite(),
                )?;
                if let Some(stamp) = own_commit_stamp.as_ref()
                    && let Some(checkpoint_id) = stamp.checkpoint_id.as_ref()
                {
                    storage.create_group_state_checkpoint(
                        &group_id,
                        &cgka_traits::storage::GroupStateCheckpointRef {
                            id: checkpoint_id.clone(),
                            resulting_epoch: EpochId(mls_group.epoch().as_u64()),
                        },
                    )?;
                }
                if let Some(message_id) = origin_commit_id.as_ref() {
                    // Enrich the stored wire record with the convergence stamp
                    // (when one was captured above) in the same write that marks
                    // it `Processed`, so a post-restart stored-convergence pass
                    // can rebuild this commit's branch as a pre-validated
                    // candidate instead of silently pruning it.
                    crate::openmls_projection::stamp_processed_own_commit_record(
                        storage,
                        message_id,
                        own_commit_stamp.take(),
                    )?;
                    if let Some(maintenance) = storage.maintenance_storage()
                        && let Some(mut evolution) = maintenance
                            .list_group_evolutions_for_group(&group_id)?
                            .into_iter()
                            .find(|evolution| {
                                evolution.signed_message_id.as_ref() == Some(message_id)
                            })
                    {
                        evolution.phase = cgka_traits::maintenance::GroupEvolutionPhase::Confirmed;
                        maintenance.put_group_evolution(&evolution)?;
                    }
                }
                if let Some(intent_id) = queued_intent.as_ref() {
                    storage.delete_queued_outbound_intent(intent_id)?;
                }
                if let Some(fanout) = confirmed_fanout.as_ref() {
                    if retire_fanout {
                        storage.delete_outbound_fanout(fanout.message_id())?;
                    } else {
                        storage.put_outbound_fanout(fanout)?;
                    }
                }
                // Anchor retention and native membership work can fail too.
                // Keep them in the merge transaction so retry still sees the
                // original source tree and attached staged commit.
                self.retain_current_epoch_snapshot_on_storage(storage, &group_id, g.epoch)?;
                if !matches!(
                    kind,
                    crate::epoch_manager::PendingKind::Disband
                        | crate::epoch_manager::PendingKind::ReInit
                ) {
                    let after = crate::membership_effects::MembershipSnapshot::capture(
                        &mls_group,
                        self.identity.self_id(),
                        g.removed,
                    );
                    membership_effects =
                        Some(self.prepare_canonical_membership_effects_on_storage(
                            storage,
                            &group_id,
                            &previous_membership,
                            &after,
                            None,
                        )?);
                }
                indexed_route =
                    self.persist_transport_group_route_in(storage, &group_id, &mls_group);
                Ok(())
            })?;

        // #740 rotation: mirror the transport route committed in the merge
        // transaction into the in-memory fast-path map.
        if let Some(route) = indexed_route {
            self.transport_group_id_index
                .insert(route, group_id.clone());
        }

        // Durable state has committed. From here on the steps are in-memory
        // state-machine transitions (idempotent-unsafe but infallible w.r.t. the
        // backend) plus best-effort cleanup. Kind discriminates create (always
        // `GroupCreated`) from evolution (always `EpochChanged`).
        let (group_id, new_epoch) = self.epoch_manager.confirm_publish(pending)?;
        self.invalidate_deferred_peel_candidate_cache(&group_id);
        if let (Some(fanout), Some(confirmed)) = (fanout.take(), confirmed_fanout) {
            *fanout = confirmed;
        }
        if has_pending_commit {
            // A proposal-arrival signal only resets scheduling for its source
            // epoch. Confirming any commit crosses that boundary, so no
            // signal from the prior epoch remains actionable.
            self.valid_proposal_groups.remove(&group_id);
        }
        self.audit_with_context(
            Some(&group_id),
            audit_context.clone(),
            crate::audit_helpers::epoch_confirmed_event(
                EpochId(new_epoch.0.saturating_sub(1)),
                new_epoch,
                crate::audit_helpers::pending_kind_str(kind),
            ),
        );
        self.audit_with_context(
            Some(&group_id),
            audit_context.clone(),
            crate::audit_helpers::epoch_state_changed_event(
                Some("pending_publish"),
                "stable",
                new_epoch,
                "publish_confirmed",
                Some(pending),
                Some(crate::audit_helpers::pending_kind_str(kind)),
            ),
        );
        // The transport id of the commit we just confirmed. It identifies the
        // rows the upcoming `GroupStateChanged` events synthesize, so they can be
        // invalidated by origin commit if this commit later loses a fork. The
        // `Processed` state write already landed in the durable transaction
        // above; here we only emit the audit line.
        if let Some(message_id) = origin_commit_id.as_ref() {
            self.audit_with_context(
                Some(&group_id),
                audit_context.clone(),
                crate::audit_helpers::message_state_changed_event(
                    hex::encode(message_id.as_slice()),
                    MessageState::Processed,
                    "publish_confirmed",
                ),
            );
        }
        self.schedule_drain_for_retained_outbound_intents(&group_id);
        let event = match kind {
            crate::epoch_manager::PendingKind::CreateGroup => GroupEvent::GroupCreated { group_id },
            crate::epoch_manager::PendingKind::GroupEvolution => GroupEvent::EpochChanged {
                group_id,
                from: EpochId(new_epoch.0.saturating_sub(1)),
                to: new_epoch,
            },
            crate::epoch_manager::PendingKind::Disband
            | crate::epoch_manager::PendingKind::ReInit => GroupEvent::EpochChanged {
                group_id,
                from: EpochId(new_epoch.0.saturating_sub(1)),
                to: new_epoch,
            },
        };
        let replay_group_id = match &event {
            GroupEvent::GroupCreated { group_id } | GroupEvent::EpochChanged { group_id, .. } => {
                group_id.clone()
            }
            _ => unreachable!("confirm only emits create/evolution events"),
        };
        self.events_buf.push_back(event.clone());
        if matches!(
            kind,
            crate::epoch_manager::PendingKind::Disband | crate::epoch_manager::PendingKind::ReInit
        ) {
            self.schedule_pending_convergence_group(&replay_group_id);
            return Ok(event);
        }
        if kind == crate::epoch_manager::PendingKind::GroupEvolution {
            for (actor, change) in activity_before.changes(
                &crate::openmls_projection::group_activity::GroupActivitySnapshot::capture(
                    &mls_group,
                ),
                self.identity.self_id(),
                &additions,
                &leavers,
            ) {
                self.push_group_state_change(
                    &replay_group_id,
                    new_epoch,
                    Some(actor),
                    change,
                    origin_commit_id.clone(),
                );
            }
        }
        if let Some(prepared) = membership_effects {
            self.finish_canonical_membership_effects(&replay_group_id, prepared);
        }
        self.replay_buffered_messages(&replay_group_id);
        Ok(event)
    }

    pub(crate) fn do_publish_failed(
        &mut self,
        pending: PendingStateRef,
    ) -> Result<(), EngineError> {
        self.do_publish_failed_with_fanout(pending, None, None, None)
    }

    /// Roll back `pending`, which no endpoint accepted. With `retired`, the
    /// queued intent it was drained from is retired for good, as when its
    /// event fits none of its relays (mdk#2334) or reached none of them
    /// (mdk#2332): the record is deleted in the rollback's transaction and
    /// the retirement announced once that commits, so no later drain
    /// prepares it again. Without it, a drained intent stays queued for the
    /// next drain.
    ///
    /// With `fanout`, it must be complete with no target accepted and none
    /// that may hold the event (mdk#1577): a commit a relay may have
    /// forwarded is never rolled back, whoever asks.
    ///
    /// The same transaction records a change whose caller was already given
    /// an unresolved result (mdk#2332): the retired intent, or, with
    /// `direct` on a later pass, the host's change `fanout` names.
    pub(crate) fn do_publish_failed_with_fanout(
        &mut self,
        pending: PendingStateRef,
        mut fanout: Option<&mut OutboundFanout>,
        retired: Option<(&QueuedOutboundIntent, QueuedIntentRetirement<'_>)>,
        direct: Option<DirectChangeRollback>,
    ) -> Result<(), EngineError> {
        let PendingPublication {
            group_id,
            kind,
            audit_context,
            origin_commit: origin_commit_id,
            queued_intent,
            ..
        } = self
            .epoch_manager
            .publication(pending)
            .ok_or(EngineError::UnknownPending)?
            .clone();

        let mut mls_group = self.load_mls_group(&group_id)?;

        let rolled_back_fanout = fanout
            .as_deref()
            .map(|fanout| {
                let outcome = fanout.outcome();
                if fanout.pending_ref() != Some(pending)
                    || outcome.accepted_targets != 0
                    || !outcome.fanout_complete
                    || fanout.possible_exposure()
                {
                    return Err(EngineError::Other(
                        "fanout is not a complete all-failed unexposed matching pending publish"
                            .into(),
                    ));
                }
                let mut rolled_back = fanout.clone();
                rolled_back.mark_mls_rolled_back().map_err(|_| {
                    EngineError::Other("fanout MLS rollback transition failed".into())
                })?;
                Ok(rolled_back)
            })
            .transpose()?;
        let not_delivered = self.change_not_delivered(
            &group_id,
            fanout.as_deref(),
            origin_commit_id.as_ref(),
            retired,
            direct,
        );

        let has_pending_commit = mls_group.pending_commit().is_some();
        let pending_was_self_remove_only = mls_group.pending_commit().is_some_and(|staged| {
            let mut count = 0usize;
            staged.queued_proposals().all(|queued| {
                count += 1;
                matches!(queued.proposal(), openmls::prelude::Proposal::SelfRemove)
            }) && count > 0
        });
        let refused_leave = self.leave_request_after_refused_step_down(
            &group_id,
            origin_commit_id.as_ref(),
            EpochId(mls_group.epoch().as_u64()),
        )?;
        // Read before the durable step: after it the slot is gone, and an
        // error would send the caller back to repeat a finished rollback.
        let waiting_leaves = self
            .self_remove_auto_commits_to_restore(&group_id, EpochId(mls_group.epoch().as_u64()))?;
        self.storage
            .with_transaction(|storage| -> Result<(), EngineError> {
                // No endpoint accepted the commit, so nothing can supersede it
                // later: the caller already learned the failure directly and
                // the retained intent must not be re-issued behind its back.
                if let Some(origin_commit_id) = origin_commit_id.as_ref() {
                    storage.delete_own_commit_intent(origin_commit_id)?;
                }
                // Republishing the same event cannot succeed, so retire the
                // intent with the rollback that undoes it: a failure or a
                // crash leaves both, and the refusal can run again.
                if let Some((record, _)) = retired {
                    storage.delete_queued_outbound_intent(&record.id)?;
                }
                // The caller holds an unresolved result, so the outcome must
                // outlive the events that announce it.
                if let Some(record) = not_delivered.as_ref() {
                    storage.put_change_not_delivered(record)?;
                }
                if let Some(request) = refused_leave.as_ref() {
                    storage.put_leave_request(request)?;
                }
                if has_pending_commit {
                    let source_epoch = EpochId(mls_group.epoch().as_u64());
                    // No endpoint accepted this staged evolution. Retire its
                    // exact Welcomes in the same transaction as the MLS rewind
                    // so a higher-layer repair index cannot deliver an orphan.
                    if kind == crate::epoch_manager::PendingKind::GroupEvolution {
                        crate::message_processor::transition_staged_invite_welcomes(
                            storage,
                            &group_id,
                            source_epoch,
                            origin_commit_id.as_ref(),
                            MessageState::Failed,
                            self.wall_clock.now(),
                            self.ratchet_tree_custody_policy.retention_secs,
                        )?;
                    } else if kind == crate::epoch_manager::PendingKind::CreateGroup
                        && rolled_back_fanout.is_none()
                    {
                        // A legacy create can fail before sealing and binding
                        // its first fanout. Discard the unpublished artifacts
                        // with the founding Add, not the solo group itself.
                        for record in storage.list_openmls_messages_in_states(
                            &group_id,
                            &[MessageState::Sent],
                            source_epoch,
                            cgka_traits::storage::OpenMlsContentFilter::NoOpenMlsMessage,
                        )? {
                            if record.epoch == source_epoch
                                && matches!(
                                    StoredMessagePayload::decode(&record.payload)
                                        .map_err(|e| EngineError::Serialize(format!("{e:?}")))?,
                                    StoredMessagePayload::UnsealedWelcome {
                                        origin: UnsealedWelcomeOrigin::LegacyCreate,
                                        ..
                                    }
                                )
                            {
                                storage.delete_message(&record.id)?;
                            }
                        }
                    }
                    let tx_provider =
                        EngineOpenMlsProvider::<S>::new(&self.crypto, storage.mls_storage());
                    mls_group
                        .clear_pending_commit(tx_provider.storage())
                        .map_err(|e| EngineError::Backend(format!("clear_pending: {e:?}")))?;
                    if pending_was_self_remove_only {
                        // Auto-commit preparation started from an empty
                        // OpenMLS proposal store and queued only its selected
                        // SelfRemove references. Drop that staging residue so
                        // the durable retained-message scan can deterministically
                        // rebuild the same selection after publish failure.
                        mls_group
                            .clear_pending_proposals(tx_provider.storage())
                            .map_err(|e| {
                                EngineError::Backend(format!("clear_pending_proposals: {e:?}"))
                            })?;
                    }
                }

                // Re-derive the Marmot projection in the same durable unit as the
                // MLS clear and fanout terminal state.
                let mut g = self.live_group_record_in(storage, &group_id)?;
                g.epoch = EpochId(mls_group.epoch().as_u64());
                g.members = crate::group_lifecycle::marmot_members(&mls_group);
                g.required_capabilities = required_capabilities_from_group(&mls_group);
                crate::group_lifecycle::mirror_app_components_into_record(&mls_group, &mut g);
                storage.put_group_with_roster(
                    &g,
                    &crate::group_lifecycle::committed_members(&mls_group),
                )?;
                if let Some(fanout) = rolled_back_fanout.as_ref() {
                    storage.put_outbound_fanout(fanout)?;
                }
                if let Some(message_id) = origin_commit_id.as_ref()
                    && let Some(maintenance) = storage.maintenance_storage()
                    && let Some(evolution) = maintenance
                        .list_group_evolutions_for_group(&group_id)?
                        .into_iter()
                        .find(|evolution| evolution.signed_message_id.as_ref() == Some(message_id))
                {
                    // No relay accepted the event, so compensate the staged
                    // evolution in the same transaction as the MLS clear.
                    maintenance.delete_group_evolution(&evolution.id)?;
                }
                if kind == crate::epoch_manager::PendingKind::Disband {
                    storage.clear_disband_candidates(&group_id)?;
                    if let Some(mut request) = storage.disband_request(&group_id)? {
                        request.last_prepared_epoch = None;
                        storage.put_disband_request(&request)?;
                    }
                } else if kind == crate::epoch_manager::PendingKind::ReInit {
                    crate::reinit::clear_reinit_staging_in_storage(storage, &group_id, true, true)?;
                }
                Ok(())
            })?;

        if let (Some(fanout), Some(rolled_back)) = (fanout.take(), rolled_back_fanout) {
            *fanout = rolled_back;
        }
        if let Some(request) = refused_leave {
            self.leave_requests.insert(group_id.clone(), request);
            self.schedule_pending_convergence_group(&group_id);
        }
        // Announced before any fallible step below: the retirement is durable.
        if let Some((record, retirement)) = retired {
            self.announce_refused_queued_intent(record, retirement);
        }
        if let Some(record) = not_delivered
            && record.origin == ChangeOrigin::Direct
        {
            self.announce_change_not_delivered(record);
        }
        let pending_epoch_pre = EpochId(mls_group.epoch().as_u64());
        let (group_id, prior_epoch) = self.epoch_manager.rollback_publish(pending)?;
        self.invalidate_deferred_peel_candidate_cache(&group_id);
        self.audit_with_context(
            Some(&group_id),
            audit_context.clone(),
            crate::audit_helpers::epoch_rolled_back_event(
                pending_epoch_pre,
                prior_epoch,
                crate::audit_helpers::pending_kind_str(kind),
            ),
        );
        self.audit_with_context(
            Some(&group_id),
            audit_context,
            crate::audit_helpers::epoch_state_changed_event(
                Some("pending_publish"),
                "stable",
                prior_epoch,
                "publish_failed",
                Some(pending),
                Some(crate::audit_helpers::pending_kind_str(kind)),
            ),
        );
        if matches!(
            kind,
            crate::epoch_manager::PendingKind::Disband | crate::epoch_manager::PendingKind::ReInit
        ) {
            self.schedule_pending_convergence_group(&group_id);
        }
        if kind == crate::epoch_manager::PendingKind::ReInit {
            if let Some(guards) = self.reinit_guard_groups.as_mut() {
                guards.remove(&group_id);
            }
            if !self.deferred_reinit_welcome_ids.is_empty() {
                self.reevaluate_deferred_reinit_welcomes(&group_id);
            }
        }
        if queued_intent.is_some() {
            self.schedule_pending_convergence_group(&group_id);
        }
        self.schedule_drain_for_retained_outbound_intents(&group_id);
        self.insert_self_remove_auto_commit_schedules(&group_id, &waiting_leaves, prior_epoch);
        self.replay_buffered_messages(&group_id);
        Ok(())
    }

    /// The not-delivered record a rollback writes, if its change's caller was
    /// already given an unresolved result (mdk#2332): a retired queued intent
    /// on any pass, or a host's direct change, which `fanout` names, on a pass
    /// after the call that staged it. An automatic commit, and a fanout
    /// stored before fanouts named host changes, write none.
    fn change_not_delivered(
        &self,
        group_id: &GroupId,
        fanout: Option<&OutboundFanout>,
        origin_commit_id: Option<&cgka_traits::types::MessageId>,
        retired: Option<(&QueuedOutboundIntent, QueuedIntentRetirement<'_>)>,
        direct: Option<DirectChangeRollback>,
    ) -> Option<ChangeNotDelivered> {
        let commit_id = fanout
            .map(|fanout| fanout.message_id())
            .or(origin_commit_id)?
            .clone();
        let (origin, intent_kind, reason) = match retired {
            Some((record, retirement)) => (
                ChangeOrigin::QueuedIntent {
                    intent_id: record.id.clone(),
                },
                crate::audit_helpers::send_intent_kind_str(&record.intent).to_owned(),
                retirement.reason(),
            ),
            None => {
                let direct = direct.filter(|direct| direct.pass == RollbackPass::Later)?;
                (
                    ChangeOrigin::Direct,
                    fanout?.host_change_kind()?.to_owned(),
                    direct.reason,
                )
            }
        };
        Some(ChangeNotDelivered {
            group_id: group_id.clone(),
            commit_id,
            origin,
            intent_kind,
            reason: reason.to_owned(),
            at_ms: self.wall_clock.now().0.saturating_mul(1_000),
        })
    }

    /// Tell the host its direct change was not applied, once the record is
    /// durable (mdk#2332). A queued intent's is told as
    /// `QueuedIntentRefused`.
    fn announce_change_not_delivered(&mut self, record: ChangeNotDelivered) {
        // Privacy-safe: the intent's kind and the reason's stable name only.
        tracing::info!(
            target: "cgka_engine::publish",
            method = "announce_change_not_delivered",
            intent_kind = record.intent_kind.as_str(),
            reason = record.reason.as_str(),
            "direct group change not delivered"
        );
        self.events_buf
            .push_back(GroupEvent::GroupChangeNotDelivered {
                group_id: record.group_id,
                commit_id: record.commit_id,
                intent_kind: record.intent_kind,
                reason: record.reason,
            });
    }

    /// Put a group back on the runtime's drain list when it still holds durable
    /// outbound intents.
    ///
    /// Retained application payloads are released by the next convergence drain
    /// (`converge_and_drain_queued_outbound_intents`). `queue_outbound_intent`
    /// arms that drain as it writes the row, but only for a `Stable` group, and
    /// only as an edge a host consumes once.
    ///
    /// Three conditions hold a queue past that arm. `PendingPublish` and halted
    /// `Unrecoverable` hold it through the caller gates — ingest buffers rather
    /// than advances the state, and the drain and send paths both return early
    /// on non-`Stable` — so arming into them would spend a schedule on a drain
    /// that returns early, and the seam that ends each re-arms on its way out
    /// instead: a publish outcome and a verified repair Welcome through this
    /// helper, quarantine recovery (`retry_hydrate_quarantined_group`)
    /// unconditionally because it has already read the group. `Stable` with an
    /// unsettled convergence pass holds it too: the pass-close seam calls this
    /// helper to re-arm (mdk#1472), and the level signal keeps the group visible
    /// as runnable work until it releases (`has_queued_outbound_intents`), which
    /// is what a scheduler re-reads once it has consumed the edge. (Across a
    /// restart, session-open hydration re-arms the drain from the same durable
    /// queue whatever state the group landed in.)
    ///
    /// Best-effort by construction: this runs after the outcome is durable, so
    /// a transient backend lock here must not fail already-committed work.
    /// Skipping the schedule is not free, though: the intents stay durable, but
    /// their release then waits until unrelated traffic happens to schedule this
    /// group or the process restarts. So a failed read — which cannot prove the
    /// queue is empty — schedules the drain anyway; a spurious no-op pass is
    /// cheaper than a stranded payload.
    pub(crate) fn schedule_drain_for_retained_outbound_intents(&mut self, group_id: &GroupId) {
        match self.storage.list_queued_outbound_intents(group_id) {
            Ok(retained) if !retained.is_empty() => {
                self.schedule_pending_convergence_group(group_id);
            }
            Ok(_) => {}
            Err(error) => {
                tracing::warn!(
                    target: "cgka_engine::publish",
                    method = "schedule_drain_for_retained_outbound_intents",
                    transient = error.is_transient(),
                    "retained-intent read failed while returning a group to Stable; scheduling the drain anyway"
                );
                self.schedule_pending_convergence_group(group_id);
            }
        }
    }
}

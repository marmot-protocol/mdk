//! Outbound send path for [`Engine`]: dispatch `SendIntent` and stage commits.
//!
//! Outbound intents are checked against local epoch state and unresolved
//! convergence inputs before any OpenMLS mutation.

use super::route_wrapped_group_message;
use super::{AdminLeaveEntry, LeaveRedrive, LeaveStep, PendingProposals};
use crate::engine::Engine;
use crate::group_lifecycle::{self};
use crate::overlay_storage::OverlayStorage;
use crate::provider::EngineOpenMlsProvider;
use cgka_traits::app_components::GROUP_ADMIN_POLICY_COMPONENT_ID;
use cgka_traits::engine::{EpochPin, OutboundWelcome, SendIntent, SendResult};
use cgka_traits::error::EngineError;
use cgka_traits::message::OwnApplicationConvergenceStamp;
use cgka_traits::peeler::GroupMessageMetadata;
use cgka_traits::ratchet_tree_reference::{OutboundRatchetTreeMode, PendingRatchetTreeRef};
use cgka_traits::storage::{LeaveBlockReason, LeaveRequest, StorageError, StorageProvider};
use cgka_traits::transport::{EncryptedPayload, TransportMessage};
use cgka_traits::types::{EpochId, GroupId, MemberId, MessageId};
use openmls::group::MlsGroup;
use openmls::messages::proposals::{AppDataUpdateProposal, Proposal};
use openmls::prelude::{BasicCredential, MlsMessageOut};
use openmls_traits::OpenMlsProvider as _;
use std::collections::HashSet;
use tls_codec::Serialize as _;

/// Whether an invite's Add Commit carries an UpdatePath even when this
/// device's leaf needs no refresh (mdk#4282).
///
/// A post-quantum UpdatePath holds one 1,120-byte X-Wing ciphertext per leaf
/// in the committer's copath resolutions. Right after a founding create that
/// is every other member, so with a path a founder's Add passes the 128 KiB
/// commit floor above about 55 members. RFC 9420 lets a Commit of only Adds
/// leave the path out, so post-quantum Adds do. OpenMLS still adds a path
/// when the leaf parameters ask for a refresh (a due device tag or `0x8013`,
/// stale capabilities), so those still ride the Add.
fn add_forces_update_path(mls_group: &MlsGroup) -> bool {
    !crate::provider::is_post_quantum_ciphersuite(mls_group.ciphersuite())
}

fn admin_policy_update(admins: &[[u8; 32]]) -> Result<Proposal, EngineError> {
    Ok(Proposal::AppDataUpdate(Box::new(
        AppDataUpdateProposal::update(
            GROUP_ADMIN_POLICY_COMPONENT_ID,
            crate::app_components::encode_admin_policy(admins)?,
        ),
    )))
}

/// A staged Commit's Welcome for one added KeyPackage, not yet recorded
/// ([`Engine::wrap_staged_welcomes`]).
pub(crate) struct WrappedWelcome {
    pub(super) welcome: OutboundWelcome,
    pub(super) key_package_ref: Vec<u8>,
    /// The transport event of the KeyPackage it answers, when it came from
    /// one.
    pub(super) key_package_event_id: Option<MessageId>,
    /// When that KeyPackage's lifetime ends, in Unix seconds.
    pub(super) key_package_not_after: u64,
}
const MAX_RECOVERY_MEMBERS: usize = 32;

struct InviteInputs {
    key_packages: Vec<cgka_traits::engine::KeyPackage>,
    parsed_kps: Vec<openmls::prelude::KeyPackage>,
    admin_update: Option<Vec<[u8; 32]>>,
}

impl<S: StorageProvider> Engine<S> {
    pub(crate) fn wrap_handshake(
        &self,
        ciphertext: Vec<u8>,
        ctx: &cgka_traits::group_context::GroupContextSnapshot,
    ) -> Result<(TransportMessage, Vec<u8>), EngineError> {
        let payload = EncryptedPayload {
            ciphertext,
            aad: vec![],
        };
        let msg = self
            .peeler
            .wrap_group_message(&payload, ctx)
            .map_err(EngineError::Peeler)?;
        Ok((route_wrapped_group_message(msg, ctx), payload.ciphertext))
    }

    /// Validate and allocate the pending-publish transition before committing durable rows.
    pub(crate) fn prepare_membership_publish(
        &mut self,
        group_id: &GroupId,
        pre_commit_epoch: EpochId,
    ) -> Result<crate::epoch_manager::PreparedPendingPublish, EngineError> {
        let new_epoch = EpochId(pre_commit_epoch.0.saturating_add(1));
        self.epoch_manager.prepare_pending(
            group_id.clone(),
            pre_commit_epoch,
            new_epoch,
            crate::epoch_manager::PendingKind::GroupEvolution,
            self.current_audit_context.clone(),
        )
    }

    /// Install the staged Commit once its durable rows have committed.
    pub(crate) fn install_membership_publish(
        &mut self,
        group_id: &GroupId,
        prepared: crate::epoch_manager::PreparedPendingPublish,
        commit_msg: &TransportMessage,
    ) -> cgka_traits::engine_state::PendingStateRef {
        let new_epoch = prepared.new_epoch();
        let pending_ref = prepared.pending_ref();
        self.invalidate_deferred_peel_candidate_cache(prepared.group_id());
        self.epoch_manager
            .commit_pending(prepared, Some(commit_msg.id.clone()));
        self.audit_group(
            group_id,
            crate::audit_helpers::epoch_state_changed_event(
                Some("stable"),
                "pending_publish",
                new_epoch,
                "begin_pending",
                Some(pending_ref),
                Some(crate::audit_helpers::pending_kind_str(
                    crate::epoch_manager::PendingKind::GroupEvolution,
                )),
            ),
        );
        pending_ref
    }

    pub(crate) fn do_send_ready(&mut self, intent: SendIntent) -> Result<SendResult, EngineError> {
        self.do_send_ready_with_reissue_attempts(intent, 0)
    }

    /// `do_send_ready` for an intent that has already been re-queued
    /// `reissue_attempts` times after losing same-epoch races (mdk#1734).
    pub(crate) fn do_send_ready_with_reissue_attempts(
        &mut self,
        intent: SendIntent,
        reissue_attempts: u32,
    ) -> Result<SendResult, EngineError> {
        self.do_send_ready_with_reissue_attempts_and_ratchet_tree_mode(
            intent,
            reissue_attempts,
            OutboundRatchetTreeMode::Inline,
        )
    }

    pub(crate) fn do_send_ready_with_reissue_attempts_and_ratchet_tree_mode(
        &mut self,
        intent: SendIntent,
        reissue_attempts: u32,
        ratchet_tree_mode: OutboundRatchetTreeMode,
    ) -> Result<SendResult, EngineError> {
        self.do_send_ready_staged(
            intent,
            reissue_attempts,
            PendingProposals::Consume,
            ratchet_tree_mode,
        )
    }

    pub(crate) fn do_send_ready_with_ratchet_tree_mode(
        &mut self,
        intent: SendIntent,
        ratchet_tree_mode: OutboundRatchetTreeMode,
    ) -> Result<SendResult, EngineError> {
        self.do_send_ready_staged(intent, 0, PendingProposals::Consume, ratchet_tree_mode)
    }

    /// `do_send_ready`, choosing what an `UpdateAppComponents` Commit does with
    /// proposals pending in the store, and `ratchet_tree_mode` for eligible
    /// Add Commits (`R7`).
    fn do_send_ready_staged(
        &mut self,
        intent: SendIntent,
        reissue_attempts: u32,
        pending_proposals: PendingProposals,
        ratchet_tree_mode: OutboundRatchetTreeMode,
    ) -> Result<SendResult, EngineError> {
        let group_id = crate::audit_helpers::send_intent_group_id(&intent);
        if self.storage.disband_tombstone(&group_id)?.is_some() {
            return Err(super::refused_transition(
                "Disbanded",
                crate::audit_helpers::send_intent_kind_str(&intent),
                "Disbanded is terminal",
            ));
        }
        if self.has_reinit_tombstone(&group_id)? {
            return Err(super::refused_transition(
                "Reinitialized",
                crate::audit_helpers::send_intent_kind_str(&intent),
                "Reinitialized is terminal",
            ));
        }
        // A local copy marked removed is terminal for outbound work: the spec
        // forbids preparing/publishing anything for it (member-departure.md,
        // "Realizing removal"), and the underlying OpenMLS state would only
        // fail with an opaque `UseAfterEviction` backend error anyway. Gate
        // here (not just `do_send`) so queued-intent drains hit the same
        // deterministic terminal error. Every intent kind is blocked,
        // including `Leave` — there is nothing left to leave. Disband reaches
        // the tombstone gate above first, so the message below stays
        // accurate.
        let group = self.stored_group_record(&group_id)?;
        self.check_outbound_copy(&group_id, group.as_ref(), &intent)?;
        // Queued-intent drains call this method directly. A disband request or
        // inbound terminal candidate can arrive after an ordinary intent was
        // queued, so the durable gate must be repeated here before dispatch.
        if let Some(error) = self.pending_terminal_transition(&group_id, &intent)? {
            return Err(error);
        }
        self.resume_unfinished_staging_cleanup(&group_id)?;
        // Retain the intent behind every own group evolution through the
        // rewind horizon, so a supersession can re-issue it
        // (mdk#1734). The baseline is read before staging so it describes the
        // state the caller was looking at.
        let recording = self.own_commit_recording(&intent)?;
        let retained_intent = recording.as_ref().map(|_| intent.clone());
        let source_epoch = group.as_ref().map(|group| group.epoch).unwrap_or_default();
        // Batch staging + own-commit intent retention into a single storage
        // transaction so normal commits pay one commit/fsync instead of two.
        // `RecoverMembers` keeps its separate boundaries to preserve its
        // crash-hook checkpoints (`recovery_after_preparing` /
        // `recovery_after_staging`).
        let batch_with_intent =
            recording.is_some() && !matches!(&intent, SendIntent::RecoverMembers { .. });
        let run_stage = |engine: &mut Self, intent: SendIntent| match intent {
            SendIntent::AppMessage {
                group_id,
                payload,
                expected_epoch,
                only_to_members,
            } => engine.do_send_app_message(group_id, payload, expected_epoch, only_to_members),
            SendIntent::Invite {
                group_id,
                key_packages,
                initial_admins,
            } => engine.do_send_member_adds(
                group_id,
                key_packages,
                initial_admins,
                Vec::new(),
                ratchet_tree_mode,
                None,
            ),
            SendIntent::RecoverMembers { group_id, members } => {
                if members.is_empty() || members.len() > MAX_RECOVERY_MEMBERS {
                    return Err(EngineError::Other(format!(
                        "recovery requires 1 to {MAX_RECOVERY_MEMBERS} member grants"
                    )));
                }
                engine.do_send_member_adds(
                    group_id,
                    Vec::new(),
                    Vec::new(),
                    members,
                    OutboundRatchetTreeMode::Inline,
                    None,
                )
            }
            SendIntent::RemoveMembers { group_id, members } => {
                engine.do_send_remove_members(group_id, members)
            }
            SendIntent::FinishUndoneLeaves { group_id, leaves } => {
                let members = engine.current_undone_leavers(&group_id, &leaves)?;
                if members.is_empty() {
                    return Ok(SendResult::NoChange { group_id });
                }
                engine.do_send_remove_members(group_id, members)
            }
            SendIntent::AddOwnAccountDevices {
                group_id,
                siblings,
                forwarded,
            } => engine.add_own_devices_with_ratchet_tree_mode(
                group_id,
                siblings,
                forwarded,
                ratchet_tree_mode,
            ),
            SendIntent::RemoveOwnAccountDevices {
                group_id,
                leaf_signature_keys,
            } => engine.do_send_remove_own_account_devices(group_id, leaf_signature_keys),
            SendIntent::Leave { group_id } => engine.do_send_leave(group_id),
            // The drain reaching an admin's leave that `do_send` queued behind
            // earlier intents. Kept whole so no path can send it as a plain
            // Leave from an admin.
            SendIntent::StepDownAndLeave { group_id } => {
                engine.prepare_queued_admin_leave(group_id)
            }
            SendIntent::SelfUpdate { group_id } => engine.do_send_self_update(group_id),
            SendIntent::UpdateAppComponents { group_id, updates } => match pending_proposals {
                PendingProposals::Consume => {
                    engine.do_send_update_app_components(group_id, updates)
                }
                PendingProposals::Keep => {
                    engine.do_send_isolated_app_component_updates(group_id, updates)
                }
            },
            SendIntent::ReplaceDeviceEntry {
                group_id,
                slot,
                expected,
                entry,
            } => engine.do_send_replace_device_entry(group_id, slot, *expected, *entry),
            SendIntent::ReplaceAccountEntry {
                group_id,
                expected,
                entry,
            } => engine.do_send_replace_account_entry(group_id, *expected, *entry),
            SendIntent::UpdateGroupData {
                group_id,
                name,
                description,
            } => engine.do_send_update_group_data(group_id, name, description),
            SendIntent::EnableDisbanding { group_id } => {
                engine.do_enable_group_disbanding(group_id)
            }
            SendIntent::EnableAccountDevices { group_id } => {
                engine.do_enable_account_devices(group_id)
            }
            SendIntent::LinkDevice {
                group_id,
                key_package,
                roster_update,
                deliver_until,
            } => engine.do_send_link_device(group_id, key_package, roster_update, deliver_until),
            SendIntent::UnlinkDevice {
                group_id,
                leaf_signature_key,
                roster_update,
            } => engine.do_send_unlink_device(group_id, leaf_signature_key, roster_update),
            SendIntent::RecordRemovedSlot {
                group_id,
                roster_update,
            } => engine.do_send_record_removed_slot(group_id, roster_update),
            SendIntent::ImportDeviceGroupRejections {
                group_id,
                roster_update,
            } => engine.do_send_import_device_group_rejections(group_id, roster_update),
            SendIntent::MarkDeviceGroupMoved {
                group_id,
                slot,
                expected,
            } => engine.do_send_mark_device_group_moved(group_id, slot, *expected),
            SendIntent::Disband { group_id } => engine.do_request_disband(group_id),
        };
        if batch_with_intent {
            let mut staged_pending: Option<cgka_traits::engine_state::PendingStateRef> = None;
            let mut intent_failed = false;
            let tx_storage = std::sync::Arc::clone(&self.storage);
            let tx_result: Result<SendResult, EngineError> = tx_storage.with_transaction(|_| {
                let staged = run_stage(self, intent)?;
                if let SendResult::GroupEvolution { pending, .. } = &staged {
                    staged_pending = Some(*pending);
                }
                if let (
                    Some((_, baseline)),
                    Some(retained_intent),
                    SendResult::GroupEvolution { msg, .. },
                ) = (recording, retained_intent, &staged)
                    && let Err(error) = self.record_own_commit_intent(
                        msg.id.clone(),
                        group_id.clone(),
                        source_epoch,
                        retained_intent,
                        baseline,
                        reissue_attempts,
                    )
                {
                    intent_failed = true;
                    return Err(error);
                }
                Ok(staged)
            });
            if tx_result.is_err()
                && let Some(pending) = staged_pending
            {
                // Transactional backends (SQLite) already rolled back the
                // staging writes; drop any cached staged `MlsGroup` and run
                // `do_publish_failed` so both in-memory `epoch_manager` state
                // and non-transactional backends release the slot.
                self.mls_group_cache.forget_group(&group_id);
                if intent_failed {
                    self.do_publish_failed(pending)?;
                } else {
                    let _ = self.do_publish_failed(pending);
                }
            }
            return tx_result;
        }
        let result = run_stage(self, intent);
        if let (
            Some((_, baseline)),
            Some(retained_intent),
            Ok(SendResult::GroupEvolution { msg, pending, .. }),
        ) = (recording, retained_intent, &result)
            && let Err(error) = self.record_own_commit_intent(
                msg.id.clone(),
                group_id,
                source_epoch,
                retained_intent,
                baseline,
                reissue_attempts,
            )
        {
            // Staging already acquired the pending publication slot. If
            // intent retention fails, the caller receives no handle with
            // which to release it, so compensate before returning.
            self.do_publish_failed(*pending)?;
            return Err(error);
        }
        result
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "invite input validation checks group state, invitees, admin updates, recovery grants, and sibling recovery staging"
    )]
    fn invite_inputs(
        &self,
        mls_group: &MlsGroup,
        existing: &cgka_traits::group::Group,
        key_packages: Vec<cgka_traits::engine::KeyPackage>,
        initial_admins: &[MemberId],
        recovery_sources: &[cgka_traits::group_recovery::GroupMemberRecovery],
        sibling_recovery_staging: Option<&crate::sibling_recovery::SiblingRecoveryWelcomeStaging>,
        include_ratchet_tree: bool,
    ) -> Result<InviteInputs, EngineError> {
        // Validate capabilities (same rule as create_group — see Risk #1
        // capability doc). The group's required capabilities cover required MLS
        // primitives and required app components; additionally fold in the
        // per-member role capabilities the agent-text-stream-QUIC component's
        // `required_member_roles` mask demands (#177,
        // agent-text-stream-quic-v1.md): a client MUST NOT invite a member whose
        // KeyPackage does not advertise every required role capability.
        let required = crate::capability_manager::effective_required_capabilities(
            &existing.required_capabilities,
            mls_group,
        );
        // A device already in the group is skipped rather than added again:
        // its new leaf would repeat a signature key, and OpenMLS refuses the
        // whole Commit. So is a second package from one device in this invite.
        let current_members = crate::group_lifecycle::marmot_members(mls_group);
        let mut signature_keys = current_members
            .iter()
            .map(|member| member.credential.clone())
            .collect::<HashSet<_>>();
        let mut source_kps = Vec::with_capacity(key_packages.len());
        let mut parsed_kps = Vec::with_capacity(key_packages.len() + recovery_sources.len());
        for kp in key_packages {
            let parsed = self.parse_key_package(&kp)?;
            if parsed.ciphersuite() != mls_group.ciphersuite() {
                return Err(EngineError::UnsupportedCiphersuite {
                    got: u16::from(parsed.ciphersuite()),
                    required: u16::from(mls_group.ciphersuite()),
                });
            }
            if !signature_keys.insert(parsed.leaf_node().signature_key().as_slice().to_vec()) {
                continue;
            }
            if kp.protocol_profile != existing.protocol_profile {
                return Err(EngineError::InvalidAccountIdentityProof(format!(
                    "cannot invite a {:?} KeyPackage into a {:?} group",
                    kp.protocol_profile, existing.protocol_profile
                )));
            }
            crate::capability_manager::check_key_package_capabilities_and_proofs(
                mls_group,
                &required,
                &parsed,
                "invite KeyPackage",
            )?;
            source_kps.push(kp);
            parsed_kps.push(parsed);
        }
        // Recovery deliberately replaces the exact removed leaf. Never apply
        // ordinary-invite deduplication to authenticated replacements.
        if let Some(staging) = sibling_recovery_staging {
            parsed_kps.push(self.validate_sibling_recovery_for_group(
                &existing.id,
                mls_group,
                existing.protocol_profile,
                &required,
                staging,
            )?);
        } else {
            for recovery in recovery_sources {
                parsed_kps.push(self.validate_recovery_for_group(
                    &existing.id,
                    mls_group,
                    existing.protocol_profile,
                    &required,
                    recovery,
                )?);
            }
        }
        if parsed_kps.is_empty() {
            return Err(EngineError::Other(
                "the invite adds no device: each one is already in the group".into(),
            ));
        }
        if !include_ratchet_tree
            && !parsed_kps
                .iter()
                .all(crate::ratchet_tree_custody::mls_key_package_supports_ratchet_tree_reference)
        {
            return Err(EngineError::Other(
                "external ratchet tree invite requires 0xf2e1 support from every invitee".into(),
            ));
        }
        let mut admin_update = None;
        if !initial_admins.is_empty() {
            // An account that already has a device here is a member, and
            // granting it admin is a separate action.
            let mut invitee_ids = Vec::with_capacity(parsed_kps.len());
            for kp in &parsed_kps {
                let id = crate::identity::validated_member_id_of_leaf(kp.leaf_node())?;
                if !current_members.iter().any(|member| member.id == id) {
                    invitee_ids.push(id);
                }
            }
            let mut admins = crate::app_components::admins_of_group(mls_group)?;
            let previous_count = admins.len();
            for admin in initial_admins {
                crate::identity::validate_credential_identity(admin.as_slice())?;
                let pk = crate::app_components::admin_pubkey_from_member_id(admin)?;
                if !invitee_ids.iter().any(|id| id == admin) {
                    return Err(EngineError::Other(
                        "initial admin must be among the invited members".into(),
                    ));
                }
                if !admins.contains(&pk) {
                    admins.push(pk);
                }
            }
            if admins.len() != previous_count {
                admin_update = Some(admins);
            }
        }
        Ok(InviteInputs {
            key_packages: source_kps,
            parsed_kps,
            admin_update,
        })
    }

    pub(crate) fn do_send_member_adds(
        &mut self,
        group_id: GroupId,
        key_packages: Vec<cgka_traits::engine::KeyPackage>,
        initial_admins: Vec<MemberId>,
        recovery_sources: Vec<cgka_traits::group_recovery::GroupMemberRecovery>,
        ratchet_tree_mode: OutboundRatchetTreeMode,
        sibling_recovery_staging: Option<crate::sibling_recovery::SiblingRecoveryWelcomeStaging>,
    ) -> Result<SendResult, EngineError> {
        let include_ratchet_tree = ratchet_tree_mode == OutboundRatchetTreeMode::Inline;
        self.epoch_manager.ensure_pending_space()?;
        // Load group + require Stable.
        let provider = EngineOpenMlsProvider::<S>::new(&self.crypto, self.storage.mls_storage());
        let mut mls_group = self.load_mls_group(&group_id)?;

        self.require_stable_send(&group_id, "Invite", "invite requires Stable")?;
        // Ordinary invitations remain admin-only. Recovery authorizes every
        // exact target below through the shared member-edit classifier, then
        // authorizes the complete staged Commit through the replay gate.
        if recovery_sources.is_empty() && sibling_recovery_staging.is_none() {
            crate::app_components::require_admin(&mls_group, &group_id, self.identity.self_id())?;
        }

        // Source-bound grants are checked against this exact pre-staging MLS
        // state, with no await between validation and staging. Replacing only
        // these leaves preserves siblings and the account-level admin policy.
        let mut recovery_removals = Vec::with_capacity(
            recovery_sources.len() + usize::from(sibling_recovery_staging.is_some()),
        );
        let mut seen_leaves = HashSet::with_capacity(recovery_removals.capacity());
        if let Some(staging) = &sibling_recovery_staging {
            seen_leaves.insert(staging.resolved_leaf_index);
            recovery_removals.push(openmls::prelude::LeafNodeIndex::new(
                staging.resolved_leaf_index,
            ));
        } else {
            for recovery in &recovery_sources {
                let source = &recovery.source;
                if !seen_leaves.insert(source.leaf_index) {
                    return Err(EngineError::GroupRecoverySourceMismatch { group_id });
                }
                recovery_removals.push(openmls::prelude::LeafNodeIndex::new(source.leaf_index));
            }
        }

        let existing = self.live_group_record(&group_id)?;
        if self.new_protocol_profile == cgka_traits::group::ProtocolProfile::Current
            && existing.protocol_profile == cgka_traits::group::ProtocolProfile::Legacy
        {
            return Err(EngineError::InvalidTransition(
                cgka_traits::engine_state::InvalidTransition {
                    from: "LegacyProfile",
                    to: "Invite",
                    reason: "strict cutover forbids adding members to legacy groups",
                },
            ));
        }
        let InviteInputs {
            key_packages,
            parsed_kps,
            admin_update,
        } = self.invite_inputs(
            &mls_group,
            &existing,
            key_packages,
            &initial_admins,
            &recovery_sources,
            sibling_recovery_staging.as_ref(),
            include_ratchet_tree,
        )?;

        let pre_commit_epoch = EpochId(mls_group.epoch().as_u64());
        let pre_commit_ctx =
            crate::group_lifecycle::build_group_context_snapshot(&mls_group, &provider)?;
        let mut recovery_evolution = if let Some(staging) = &sibling_recovery_staging {
            Some(self.prepare_sibling_recovery_evolution(&group_id, &mls_group, staging)?)
        } else if !recovery_sources.is_empty() {
            Some(self.prepare_member_recovery(&group_id, &mls_group, &recovery_sources)?)
        } else {
            None
        };
        let mut pending_commit_guard = self.arm_pending_commit_guard(group_id.clone());
        if let Some(evolution) = &recovery_evolution {
            pending_commit_guard.set_recovery_evolution(evolution.id.clone());
            crate::test_crash_hooks::pause_if_requested("recovery_after_preparing");
            // Persistence may cross an expiry boundary. No OpenMLS mutation
            // is allowed until this final freshness check has passed.
            let now = self.wall_clock.now().0;
            let expired = recovery_sources
                .iter()
                .any(|recovery| recovery.expires_at <= now)
                || sibling_recovery_staging
                    .as_ref()
                    .is_some_and(|staging| staging.grant.expires_at <= now);
            if expired {
                pending_commit_guard.rollback_recovery()?;
                return Err(EngineError::GroupRecoverySourceMismatch { group_id });
            }
        }

        let prepared_pending = self.prepare_membership_publish(&group_id, pre_commit_epoch)?;
        let new_epoch = prepared_pending.new_epoch();
        let pending_ref = prepared_pending.pending_ref();

        // Batch OpenMLS commit staging (4-8 `openmls_values` writes) together
        // with the sent commit, staged Welcomes, ratchet-tree custody rows, and
        // projected group record into one SQLite transaction.
        let staged_result = self.storage.with_transaction(|storage| {
            let tx_provider = EngineOpenMlsProvider::<S>::new(&self.crypto, storage.mls_storage());
            let (commit_out, welcome_out) = if !recovery_removals.is_empty() {
                // Preparing already owns this attempt. A kill inside OpenMLS
                // staging leaves either the original state or a complete
                // pending commit that hydration can atomically abandon.
                let (commit, welcome) = self.stage_member_edits_with_ratchet_tree(
                    &mut mls_group,
                    &tx_provider,
                    &parsed_kps,
                    &recovery_removals,
                    include_ratchet_tree,
                )?;
                (
                    commit,
                    welcome.ok_or_else(|| {
                        EngineError::Backend("member recovery produced no Welcome".into())
                    })?,
                )
            } else {
                self.stage_invite(
                    &mut mls_group,
                    &tx_provider,
                    &parsed_kps,
                    admin_update.as_deref(),
                    Some(ratchet_tree_mode),
                )?
            };
            let staged_commit = mls_group
                .pending_commit()
                .ok_or_else(|| EngineError::Backend("invite produced no pending commit".into()))?;
            if !include_ratchet_tree
                && staged_commit.add_proposals().any(|queued| {
                    !crate::ratchet_tree_custody::mls_key_package_supports_ratchet_tree_reference(
                        queued.add_proposal().key_package(),
                    )
                })
            {
                return Err(EngineError::Other(
                    "external ratchet tree commit includes an Add without 0xf2e1 support".into(),
                ));
            }
            self.validate_own_commit(&mls_group, &group_id, staged_commit)?;
            if let Some(staging) = &sibling_recovery_staging {
                // Verify the coordinator's UpdatePath preserved its own
                // LeafNode.signature_key so GroupInfo.signer still hashes to
                // grant.coordinator_key_hash.
                let resulting_own_key_hash: [u8; 32] = staged_commit
                    .update_path_leaf_node()
                    .or_else(|| mls_group.own_leaf_node())
                    .map(|leaf| {
                        <sha2::Sha256 as sha2::Digest>::digest(leaf.signature_key().as_slice())
                            .into()
                    })
                    .ok_or_else(|| EngineError::GroupRecoverySourceMismatch {
                        group_id: group_id.clone(),
                    })?;
                if resulting_own_key_hash != staging.grant.coordinator_key_hash {
                    return Err(EngineError::GroupRecoverySourceMismatch {
                        group_id: group_id.clone(),
                    });
                }
            }

            let commit_bytes = commit_out
                .tls_serialize_detached()
                .map_err(|e| EngineError::Serialize(format!("{e:?}")))?;
            let split_welcome = crate::welcome_split::SplitWelcome::from_mls_message(&welcome_out)?;

            let (commit_msg, commit_bytes) = self.wrap_handshake(commit_bytes, &pre_commit_ctx)?;
            let staged_sibling_recovery = if let Some(staging) = &sibling_recovery_staging {
                if parsed_kps.len() != 1 {
                    return Err(EngineError::Backend(
                        "sibling recovery staging expects exactly one KeyPackage".into(),
                    ));
                }
                let parsed_kp = &parsed_kps[0];
                let kp_ref = crate::key_package::key_package_ref(parsed_kp)?;
                let single_welcome = split_welcome.for_key_package_ref(kp_ref.as_slice())?;
                let envelope = crate::sibling_recovery::SiblingRecoveryMessage::RecoveryWelcome(
                    crate::sibling_recovery::SiblingRecoveryWelcome {
                        group_id: group_id.clone(),
                        request_id: staging.request_id,
                        to: staging.to,
                        key_package_ref: kp_ref.as_slice().to_vec(),
                        corroborated_by_other_account: staging.corroborated_by_other_account,
                        welcome: single_welcome,
                        relays: staging.relays.clone(),
                        ratchet_tree: None,
                    },
                );
                let encoded = envelope.encode()?.into_bytes();
                let row_id = crate::sibling_recovery::sibling_recovery_welcome_row_id(
                    &commit_msg.id,
                    kp_ref.as_slice(),
                );
                Some((
                    row_id,
                    encoded,
                    kp_ref.as_slice().to_vec(),
                    cgka_traits::transport::Timestamp(parsed_kp.life_time().not_after()),
                ))
            } else {
                None
            };
            let welcomes = if staged_sibling_recovery.is_some() {
                Vec::new()
            } else {
                self.wrap_staged_welcomes(
                    &commit_msg.id,
                    &mls_group,
                    &split_welcome,
                    &key_packages,
                    &recovery_sources,
                    &parsed_kps,
                )?
            };
            crate::capability_manager::check_key_packages_carry_profile(
                existing.protocol_profile,
                &parsed_kps,
            )?;
            // Update the Marmot record with the projected post-merge member
            // list — `members()` walks this list (and `feature_status` counts the
            // pending commit's added leaves), and users expect the API to
            // reflect "what I just asked for" while the publish is pending.
            // Epoch stays at the pre-merge value; that updates on confirm.
            // On `publish_failed`, the engine re-derives from the (still-
            // unmerged) MLS state, which naturally drops the projection.
            let mut group_record = existing;
            if !recovery_removals.is_empty() {
                // Unlike an Add-only invite, the old target leaf must disappear
                // from the pending projection even when its account has siblings.
                let removed: HashSet<u32> = recovery_removals.iter().map(|idx| idx.u32()).collect();
                group_record.members = mls_group
                    .members()
                    .filter(|member| !removed.contains(&member.index.u32()))
                    .map(|member| {
                        Ok(cgka_traits::group::Member {
                            id: crate::identity::validated_member_id(&member.credential)?,
                            credential: member.signature_key,
                        })
                    })
                    .collect::<Result<Vec<_>, EngineError>>()?;
                for kp in &parsed_kps {
                    group_record.members.push(cgka_traits::group::Member {
                        id: crate::identity::validated_member_id_of_leaf(kp.leaf_node())?,
                        credential: kp.leaf_node().signature_key().as_slice().to_vec(),
                    });
                }
            } else {
                group_record.members = crate::group_lifecycle::projected_members_with_pending(
                    &mls_group,
                    &parsed_kps,
                )?;
            }

            let staged_ratchet_tree_blob = if !include_ratchet_tree {
                let mut added_leaves = Vec::with_capacity(parsed_kps.len());
                for (index, parsed_kp) in parsed_kps.iter().enumerate() {
                    let source_kp_event_id = if index < key_packages.len() {
                        key_packages[index]
                            .source
                            .as_ref()
                            .map(|src| src.event_id.clone())
                    } else if let Some(recovery) = recovery_sources.get(index - key_packages.len())
                    {
                        recovery
                            .key_package
                            .source
                            .as_ref()
                            .map(|src| src.event_id.clone())
                    } else {
                        None
                    };
                    let kp_ref = crate::key_package::key_package_ref(parsed_kp)?;
                    let kp_event_id = source_kp_event_id
                        .unwrap_or_else(|| MessageId::new(kp_ref.as_slice().to_vec()));
                    let member_id =
                        crate::identity::validated_member_id_of_leaf(parsed_kp.leaf_node())?;
                    added_leaves.push(crate::ratchet_tree_custody::StagedAddedLeafInput {
                        invitee_identity: member_id.as_slice().to_vec(),
                        key_package_event_id: kp_event_id,
                        leaf_signature_key: parsed_kp
                            .leaf_node()
                            .signature_key()
                            .as_slice()
                            .to_vec(),
                        is_own_device: member_id == *self.identity.self_id(),
                    });
                }
                Some(
                    crate::ratchet_tree_custody::build_blob_and_custody_from_staged_commit(
                        &self.crypto,
                        &mls_group,
                        staged_commit,
                        crate::ratchet_tree_custody::StagedRatchetTreeCustody {
                            group_id: &group_id,
                            source_epoch: pre_commit_epoch,
                            target_epoch: new_epoch,
                            origin_commit_id: Some(commit_msg.id.clone()),
                            added_leaves: &added_leaves,
                            created_at: self.wall_clock.now().0,
                        },
                    )?,
                )
            } else {
                None
            };

            if let Some(evolution) = recovery_evolution.as_mut() {
                // Retain ownership in the same staging transaction before
                // writing the signed-message row.
                evolution.signed_message_id = Some(commit_msg.id.clone());
                storage
                    .maintenance_storage()
                    .ok_or_else(|| {
                        EngineError::Backend("maintenance storage is unavailable".into())
                    })?
                    .put_group_evolution(evolution)?;
            }
            let ratchet_tree_pending = staged_ratchet_tree_blob
                .as_ref()
                .map(|(blob, _)| blob.pending_ref());
            let content_id = self.persist_sent_openmls_message_with_application_stamp(
                &commit_msg,
                commit_bytes.as_slice(),
                &group_id,
                pre_commit_epoch,
                None,
            )?;
            if let Some((blob, custody_records)) = &staged_ratchet_tree_blob {
                storage.put_outbound_ratchet_tree_blob(blob)?;
                storage.put_ratchet_tree_invite_custody(custody_records)?;
            }
            let welcomes =
                if let Some((row_id, encoded, kp_ref, deliver_until)) = staged_sibling_recovery {
                    let payload =
                    cgka_traits::message::StoredMessagePayload::staged_sibling_recovery_welcome(
                        encoded,
                        commit_msg.id.clone(),
                        kp_ref,
                        deliver_until,
                    )
                    .encode()
                    .map_err(|error| EngineError::Serialize(format!("{error:?}")))?;
                    storage.put_message(&cgka_traits::message::MessageRecord {
                        id: row_id,
                        group_id: group_id.clone(),
                        epoch: pre_commit_epoch,
                        state: cgka_traits::message::MessageState::Sent,
                        payload,
                        deferred_peel: None,
                    })?;
                    Vec::new()
                } else {
                    self.persist_staged_welcomes_with_ratchet_tree(
                        welcomes,
                        &group_id,
                        &commit_msg.id,
                        pre_commit_epoch,
                        None,
                        ratchet_tree_pending,
                    )?
                };
            storage.put_group_keeping_roster(&group_record)?;
            Ok::<_, EngineError>((commit_msg, welcomes, content_id))
        });
        let (commit_msg, welcomes, content_id) = match staged_result {
            Ok(staged) => staged,
            Err(error) => {
                if recovery_evolution.is_some() {
                    pending_commit_guard.rollback_recovery()?;
                }
                return Err(error);
            }
        };

        if recovery_evolution.is_some() {
            crate::test_crash_hooks::pause_if_requested("recovery_after_staging");
        }

        if let Some(evolution) = recovery_evolution.as_mut() {
            evolution.phase = cgka_traits::maintenance::GroupEvolutionPhase::Prepared;
            evolution.signed_message_id = Some(commit_msg.id.clone());
            evolution.pending_ref = Some(pending_ref);
            if let Err(error) = self.storage.with_transaction(|storage| {
                storage
                    .maintenance_storage()
                    .ok_or_else(|| {
                        EngineError::Backend("maintenance storage is unavailable".into())
                    })?
                    .put_group_evolution(evolution)?;
                Ok::<_, EngineError>(())
            }) {
                pending_commit_guard.rollback_recovery()?;
                return Err(error);
            }
        }
        self.sent_message_ids.insert(commit_msg.id.clone());
        self.sent_message_ids.insert(content_id);
        self.install_membership_publish(&group_id, prepared_pending, &commit_msg);
        pending_commit_guard.disarm();

        Ok(SendResult::GroupEvolution {
            msg: commit_msg,
            welcomes,
            pending: pending_ref,
        })
    }

    /// Address a staged Commit's Welcome once per added KeyPackage to that
    /// KeyPackage's account, naming its publication (joining.md,
    /// "Delivery"), unsealed: the session seals it. This writes nothing;
    /// [`Self::persist_staged_welcomes`] records them. Each is keyed by a
    /// local id derived from `origin_commit_id` and its KeyPackage.
    /// Parsed packages follow ordinary packages, then recovery packages.
    pub(crate) fn wrap_staged_welcomes(
        &self,
        origin_commit_id: &MessageId,
        mls_group: &MlsGroup,
        welcome: &crate::welcome_split::SplitWelcome,
        key_packages: &[cgka_traits::engine::KeyPackage],
        recovery_sources: &[cgka_traits::group_recovery::GroupMemberRecovery],
        parsed_kps: &[openmls::prelude::KeyPackage],
    ) -> Result<Vec<WrappedWelcome>, EngineError> {
        let mut welcomes = Vec::with_capacity(parsed_kps.len());
        let welcome_relays = crate::group_lifecycle::welcome_relays_for_group(mls_group)?;
        for (index, parsed_kp) in parsed_kps.iter().enumerate() {
            let is_recovery = index >= key_packages.len();
            let source_kp = if !is_recovery {
                &key_packages[index]
            } else {
                &recovery_sources[index - key_packages.len()].key_package
            };
            let recipient = {
                let bc = BasicCredential::try_from(parsed_kp.leaf_node().credential().clone())
                    .map_err(|e| EngineError::Backend(format!("credential: {e:?}")))?;
                MemberId::new(bc.identity().to_vec())
            };
            let key_package_ref = crate::key_package::key_package_ref(parsed_kp)?
                .as_slice()
                .to_vec();
            let welcome = OutboundWelcome {
                local_id: super::store::welcome_local_id(
                    origin_commit_id.as_slice(),
                    &key_package_ref,
                ),
                recipient,
                payload: EncryptedPayload {
                    ciphertext: welcome.for_key_package_ref(&key_package_ref)?,
                    aad: vec![],
                },
                metadata: crate::group_lifecycle::welcome_metadata_for_key_package(
                    source_kp,
                    parsed_kp,
                    &key_package_ref,
                    welcome_relays.as_deref(),
                    is_recovery,
                )?,
            };
            welcomes.push(WrappedWelcome {
                welcome,
                key_package_ref,
                key_package_event_id: source_kp
                    .source
                    .as_ref()
                    .map(|source| source.event_id.clone()),
                key_package_not_after: parsed_kp.life_time().not_after(),
            });
        }
        Ok(welcomes)
    }

    /// Record wrapped Welcomes as staged delivery work of `commit_id`, once
    /// its Commit is recorded. Invites and same-account Adds deliver their
    /// Welcomes this way. Each records a delivery deadline, after which it is
    /// never published: a device link's `link_deliver_until`, any other
    /// [`crate::welcome_deadline::welcome_deliver_until`] from now.
    pub(crate) fn persist_staged_welcomes(
        &self,
        welcomes: Vec<WrappedWelcome>,
        group_id: &GroupId,
        commit_id: &MessageId,
        source_epoch: EpochId,
        link_deliver_until: Option<cgka_traits::transport::Timestamp>,
    ) -> Result<Vec<OutboundWelcome>, EngineError> {
        self.persist_staged_welcomes_with_ratchet_tree(
            welcomes,
            group_id,
            commit_id,
            source_epoch,
            link_deliver_until,
            None,
        )
    }

    pub(crate) fn persist_staged_welcomes_with_ratchet_tree(
        &self,
        welcomes: Vec<WrappedWelcome>,
        group_id: &GroupId,
        commit_id: &MessageId,
        source_epoch: EpochId,
        link_deliver_until: Option<cgka_traits::transport::Timestamp>,
        ratchet_tree_pending: Option<PendingRatchetTreeRef>,
    ) -> Result<Vec<OutboundWelcome>, EngineError> {
        let now = self.wall_clock.now();
        welcomes
            .into_iter()
            .map(|welcome| {
                let outbound = welcome.welcome.clone();
                let deliver_until = link_deliver_until.unwrap_or_else(|| {
                    crate::welcome_deadline::welcome_deliver_until(
                        now,
                        welcome.key_package_not_after,
                    )
                });
                self.persist_staged_invite_welcome(
                    welcome,
                    commit_id,
                    deliver_until,
                    group_id,
                    source_epoch,
                    ratchet_tree_pending,
                )?;
                Ok(outbound)
            })
            .collect()
    }

    /// A measurement stages an inline invite on the overlay or in a rolled-back transaction.
    fn stage_invite<P: StorageProvider>(
        &self,
        mls_group: &mut MlsGroup,
        provider: &EngineOpenMlsProvider<'_, P>,
        parsed_kps: &[openmls::prelude::KeyPackage],
        admin_update: Option<&[[u8; 32]]>,
        delivery: Option<OutboundRatchetTreeMode>,
    ) -> Result<(MlsMessageOut, MlsMessageOut), EngineError> {
        let measuring = delivery.is_none();
        let inline = delivery.is_none_or(|mode| mode == OutboundRatchetTreeMode::Inline);
        let (commit, welcome, action) = if let Some(admins) = admin_update {
            let (commit, welcome) = self.stage_app_data_commit(
                mls_group,
                provider,
                crate::update_group_data::AppDataCommit {
                    adds: parsed_kps.to_vec(),
                    include_ratchet_tree: inline,
                    ..crate::update_group_data::AppDataCommit::new(
                        vec![admin_policy_update(admins)?],
                        if measuring {
                            "measure_invite"
                        } else {
                            "invite"
                        },
                    )
                },
            )?;
            let action = if measuring {
                "measure invite-with-admin"
            } else {
                "invite-with-admin"
            };
            (commit, welcome, action)
        } else {
            // OpenMLS's `add_members`, whose UpdatePath tags this device's
            // leaf when the leaf needs a tag.
            let action = if measuring { "measure" } else { "add_members" };
            let leaf_node_parameters = self.own_commit_leaf_parameters(mls_group, &[])?;
            let signer_kp = self.group_signer_key_pair(mls_group)?;
            let signer = signer_kp.signer(&self.crypto);
            let force_update_path = add_forces_update_path(mls_group);
            let mut builder = mls_group.commit_builder();
            if !measuring {
                builder = builder.consume_proposal_store(inline);
            }
            let bundle = builder
                .propose_adds(parsed_kps.iter().cloned())
                .force_self_update(force_update_path)
                .leaf_node_parameters(leaf_node_parameters)
                .load_psks(provider.storage())
                .map_err(|e| EngineError::Backend(format!("{action} load_psks: {e:?}")))?
                .use_ratchet_tree_extension(inline)
                .build(provider.crypto(), &signer, |_| true)
                .map_err(|e| EngineError::Backend(format!("{action} build: {e:?}")))?
                .stage_commit(provider)
                .map_err(|e| EngineError::Backend(format!("{action} stage: {e:?}")))?;
            let welcome = bundle.to_welcome_msg();
            (
                bundle.into_commit(),
                welcome,
                if measuring {
                    "measure invite"
                } else {
                    "add_members"
                },
            )
        };
        let welcome =
            welcome.ok_or_else(|| EngineError::Backend(format!("{action} produced no Welcome")))?;
        Ok((commit, welcome))
    }

    /// Measure an inline invite's `OutboundWelcome`s on an in-memory copy of
    /// the stored state, changing neither the engine's caches nor its
    /// `epoch_manager`, and return `(welcomes, all_invitees_support_0xf2e1)`.
    pub fn measure_inline_invite_welcomes(
        &self,
        group_id: &GroupId,
        key_packages: Vec<cgka_traits::engine::KeyPackage>,
        initial_admins: Vec<MemberId>,
    ) -> Result<(Vec<OutboundWelcome>, bool), EngineError> {
        let existing = self.live_group_record(group_id)?;
        OverlayStorage::run_read_only(self.storage.as_ref(), |storage| {
            self.measure_inline_invite_welcomes_on(
                storage,
                &existing,
                group_id,
                key_packages,
                initial_admins,
            )
        })
    }

    fn measure_inline_invite_welcomes_on(
        &self,
        storage: &OverlayStorage<'_, S>,
        existing: &cgka_traits::group::Group,
        group_id: &GroupId,
        key_packages: Vec<cgka_traits::engine::KeyPackage>,
        initial_admins: Vec<MemberId>,
    ) -> Result<(Vec<OutboundWelcome>, bool), EngineError> {
        let provider = EngineOpenMlsProvider::<OverlayStorage<'_, S>>::new(
            &self.crypto,
            storage.mls_storage(),
        );
        let mut mls_group = self
            .load_mls_group_in(storage.mls_storage(), group_id)?
            .ok_or_else(|| EngineError::UnknownGroup(group_id.clone()))?;
        crate::app_components::require_admin(&mls_group, group_id, self.identity.self_id())?;
        let InviteInputs {
            key_packages: source_kps,
            parsed_kps,
            admin_update,
        } = self.invite_inputs(
            &mls_group,
            existing,
            key_packages,
            &initial_admins,
            &[],
            None,
            true,
        )?;
        let all_support = parsed_kps
            .iter()
            .all(crate::ratchet_tree_custody::mls_key_package_supports_ratchet_tree_reference);
        let pre_commit_ctx =
            crate::group_lifecycle::build_group_context_snapshot(&mls_group, &provider)?;
        let (commit_out, welcome_out) = self.stage_invite(
            &mut mls_group,
            &provider,
            &parsed_kps,
            admin_update.as_deref(),
            None,
        )?;
        let commit_bytes = commit_out
            .tls_serialize_detached()
            .map_err(|e| EngineError::Serialize(format!("{e:?}")))?;
        let split_welcome = crate::welcome_split::SplitWelcome::from_mls_message(&welcome_out)?;
        let (commit_msg, _) = self.wrap_handshake(commit_bytes, &pre_commit_ctx)?;
        let wrapped = self.wrap_staged_welcomes(
            &commit_msg.id,
            &mls_group,
            &split_welcome,
            &source_kps,
            &[],
            &parsed_kps,
        )?;
        let welcomes = wrapped.into_iter().map(|w| w.welcome).collect();
        Ok((welcomes, all_support))
    }

    fn do_send_remove_members(
        &mut self,
        group_id: GroupId,
        members: Vec<MemberId>,
    ) -> Result<SendResult, EngineError> {
        self.epoch_manager.ensure_pending_space()?;
        let mut target_set = HashSet::new();
        let mut unique_targets = Vec::new();
        for member in members {
            if target_set.insert(member.clone()) {
                unique_targets.push(member);
            }
        }
        if unique_targets.is_empty() {
            return Err(EngineError::Other(
                "remove requires at least one member".into(),
            ));
        }
        if unique_targets
            .iter()
            .any(|member| member == self.identity.self_id())
        {
            return Err(EngineError::Other(
                "use SendIntent::Leave to remove the local member".into(),
            ));
        }

        let provider = EngineOpenMlsProvider::<S>::new(&self.crypto, self.storage.mls_storage());
        let mut mls_group = self.load_mls_group(&group_id)?;

        self.require_stable_send(&group_id, "RemoveMembers", "remove members requires Stable")?;

        let existing = self.live_group_record(&group_id)?;
        crate::app_components::require_admin(&mls_group, &group_id, self.identity.self_id())?;
        let admins = crate::app_components::admins_of_group(&mls_group)?;

        let mut leaf_indices = Vec::with_capacity(unique_targets.len());
        let mut found = HashSet::new();
        for member in mls_group.members() {
            let basic = BasicCredential::try_from(member.credential)
                .map_err(|e| EngineError::Backend(format!("credential: {e:?}")))?;
            let member_id = MemberId::new(basic.identity().to_vec());
            if target_set.contains(&member_id) {
                leaf_indices.push(member.index);
                found.insert(member_id);
            }
        }
        for member in &unique_targets {
            if !found.contains(member) {
                return Err(EngineError::UnknownMember {
                    group_id: group_id.clone(),
                    member: member.clone(),
                });
            }
        }

        let target_admins = unique_targets
            .iter()
            .map(crate::app_components::admin_pubkey_from_member_id)
            .collect::<Result<Vec<_>, _>>()?;
        if admins
            .iter()
            .all(|admin| target_admins.iter().any(|target| target == admin))
        {
            return Err(EngineError::AdminDepletion {
                group_id: group_id.clone(),
            });
        }

        let pre_commit_epoch = EpochId(mls_group.epoch().as_u64());
        let pending_commit_guard = self.arm_pending_commit_guard(group_id.clone());
        let pre_commit_ctx =
            crate::group_lifecycle::build_group_context_snapshot(&mls_group, &provider)?;

        // Admin/leaf coupling (admin-policy-v1.md "Validation"): the resulting
        // epoch must not list an admin key without a member leaf. Derive the
        // resulting admin set from the same membership delta the validator
        // (`validate_admin_leaf_coupling_for_staged_commit`) uses — current
        // leaves minus the leaves this commit removes — so an admin key is
        // dropped exactly when none of its account's leaves survives,
        // independent of how targets were expanded to leaf indices above.
        let removed_leaves: HashSet<u32> = leaf_indices.iter().map(|idx| idx.u32()).collect();
        let mut surviving_accounts: HashSet<[u8; 32]> = HashSet::new();
        for member in mls_group.members() {
            if removed_leaves.contains(&member.index.u32()) {
                continue;
            }
            if let Ok(basic) = BasicCredential::try_from(member.credential)
                && let Ok(pk) = <[u8; 32]>::try_from(basic.identity())
            {
                surviving_accounts.insert(pk);
            }
        }
        let resulting_admins: Vec<[u8; 32]> = admins
            .iter()
            .filter(|admin| surviving_accounts.contains(*admin))
            .copied()
            .collect();
        let prepared_pending = self.prepare_membership_publish(&group_id, pre_commit_epoch)?;

        let (commit_msg, content_id) = self.storage.with_transaction(|storage| {
            let tx_provider = EngineOpenMlsProvider::<S>::new(&self.crypto, storage.mls_storage());
            let commit_out = if resulting_admins.len() == admins.len() {
                // No admin loses their last leaf: a plain Remove commit carries
                // the admin set forward unchanged.
                // OpenMLS's `remove_members`, whose UpdatePath tags this
                // device's leaf when the leaf needs a tag.
                let leaf_node_parameters = self.own_commit_leaf_parameters(&mls_group, &[])?;
                let signer_kp = self.group_signer_key_pair(&mls_group)?;
                let signer = signer_kp.signer(&self.crypto);
                mls_group
                    .commit_builder()
                    .propose_removals(leaf_indices.iter().copied())
                    .leaf_node_parameters(leaf_node_parameters)
                    .load_psks(tx_provider.storage())
                    .map_err(|e| EngineError::Backend(format!("remove_members load_psks: {e:?}")))?
                    .build(tx_provider.crypto(), &signer, |_| true)
                    .map_err(|e| EngineError::Backend(format!("remove_members build: {e:?}")))?
                    .stage_commit(&tx_provider)
                    .map_err(|e| EngineError::Backend(format!("remove_members stage: {e:?}")))?
                    .into_commit()
            } else {
                // Couple an admin-policy update dropping the de-leafed admin keys
                // into the same commit. The AdminDepletion guard above ensures
                // `resulting_admins` is non-empty here.
                self.stage_app_data_commit(
                    &mut mls_group,
                    &tx_provider,
                    crate::update_group_data::AppDataCommit {
                        removals: leaf_indices,
                        ..crate::update_group_data::AppDataCommit::new(
                            vec![admin_policy_update(&resulting_admins)?],
                            "remove_members",
                        )
                    },
                )?
                .0
            };

            let staged_commit = mls_group
                .pending_commit()
                .ok_or_else(|| EngineError::Backend("remove produced no pending commit".into()))?;
            self.validate_own_commit(&mls_group, &group_id, staged_commit)?;

            let commit_bytes = commit_out
                .tls_serialize_detached()
                .map_err(|e| EngineError::Serialize(format!("{e:?}")))?;
            let (commit_msg, commit_bytes) = self.wrap_handshake(commit_bytes, &pre_commit_ctx)?;

            let mut group_record = existing;
            group_record
                .members
                .retain(|member| !target_set.contains(&member.id));
            let content_id = self.persist_sent_openmls_message_with_application_stamp(
                &commit_msg,
                commit_bytes.as_slice(),
                &group_id,
                pre_commit_epoch,
                None,
            )?;
            storage.put_group_keeping_roster(&group_record)?;
            Ok::<_, EngineError>((commit_msg, content_id))
        })?;
        self.sent_message_ids.insert(commit_msg.id.clone());
        self.sent_message_ids.insert(content_id);

        let pending_ref = self.install_membership_publish(&group_id, prepared_pending, &commit_msg);
        pending_commit_guard.disarm();

        Ok(SendResult::GroupEvolution {
            msg: commit_msg,
            welcomes: vec![],
            pending: pending_ref,
        })
    }

    fn do_send_leave(&mut self, group_id: GroupId) -> Result<SendResult, EngineError> {
        let mut existing = self.load_leave_request_state(&group_id)?;
        let requested_at_ms = existing.as_ref().map_or_else(
            || self.convergence_now_ms(),
            |request| request.requested_at_ms,
        );
        let current_epoch = self
            .live_group_record(&group_id)
            .map_err(|e| match e {
                EngineError::Storage(StorageError::NotFound) => {
                    EngineError::UnknownGroup(group_id.clone())
                }
                other => other,
            })?
            .epoch;
        if existing
            .as_ref()
            .and_then(|request| request.last_proposed_epoch)
            == Some(current_epoch)
        {
            self.leaving_groups.insert(group_id.clone());
            // Authoritative classification for "already leaving". Decided here
            // rather than by a caller-side precheck because this read and the
            // durable write below happen under the same lock: two concurrent
            // leaves can both observe "not pending" above this layer, and the
            // loser has to learn the real reason from here. Typed rather than
            // `InvalidTransition` (an engine-bug signal) so it can cross the FFI
            // boundary as a named error instead of an opaque runtime failure.
            return Err(EngineError::LeaveAlreadyRequested {
                group_id: group_id.clone(),
            });
        }

        let (msg, proposal_bytes, proposed_epoch) = self.prepare_self_remove_proposal(&group_id)?;
        let request = existing.get_or_insert_with(|| LeaveRequest {
            group_id: group_id.clone(),
            requested_at_ms,
            last_proposed_epoch: None,
            last_proposal: None,
            blocked: None,
            retry: None,
        });
        request.last_proposed_epoch = Some(proposed_epoch);
        request.last_proposal = Some(msg.id.clone());
        // From here the request owns the leave. A queued row left beside it
        // would keep the scheduler awake for a drain the leave gate stops.
        let queued = self.queued_leave_ids(&group_id)?;
        self.record_sent_openmls_message_with_leave_request(
            &msg,
            proposal_bytes.as_slice(),
            &group_id,
            proposed_epoch,
            request,
            &queued,
        )?;

        Ok(SendResult::Proposal { msg })
    }

    /// Record an admin's leave before anything is published (mdk#3014). The
    /// leave re-drive then stages the step-down and, once that state is
    /// canonical, the SelfRemove (`next_leave_step`), so a step-down that is
    /// refused, possibly exposed or superseded is staged again rather than
    /// leaving the account demoted with no leave. If the account is no longer
    /// an admin, prepare an ordinary Leave.
    ///
    /// A queued admin leave still becomes a request if the account has
    /// become the last admin. Redrive blocks it instead of refusing a leave
    /// the engine already accepted.
    fn prepare_queued_admin_leave(&mut self, group_id: GroupId) -> Result<SendResult, EngineError> {
        if let Some(request) = self.load_leave_request_state(&group_id)? {
            for id in self.queued_leave_ids(&group_id)? {
                self.storage.delete_queued_outbound_intent(&id)?;
            }
            self.schedule_pending_convergence_group(&group_id);
            return Ok(SendResult::LeaveRequested { request });
        }
        if !self.capture_group_authority_facts(&group_id)?.is_admin {
            return self.do_send_leave(group_id);
        }
        self.record_admin_leave_request(group_id, AdminLeaveEntry::Prepare)
    }

    pub(super) fn record_admin_leave_request(
        &mut self,
        group_id: GroupId,
        entry: AdminLeaveEntry,
    ) -> Result<SendResult, EngineError> {
        let request = LeaveRequest {
            group_id,
            requested_at_ms: self.convergence_now_ms(),
            last_proposed_epoch: None,
            last_proposal: None,
            blocked: None,
            retry: None,
        };
        match entry {
            AdminLeaveEntry::Send => self.put_leave_request_state(&request)?,
            AdminLeaveEntry::Prepare => {
                // Leaving the row beside the request would let the drain
                // recreate the request after a cancel.
                let queued = self.queued_leave_ids(&request.group_id)?;
                self.put_leave_request_state_replacing(&request, &queued)?;
            }
        }
        self.schedule_pending_convergence_group(&request.group_id);
        tracing::info!(
            target: "cgka_engine::leave_request",
            method = "do_request_admin_leave",
            "admin leave request recorded"
        );
        Ok(SendResult::LeaveRequested { request })
    }

    /// The group's queued leaves. Once a request owns the leave, they retire.
    fn queued_leave_ids(&self, group_id: &GroupId) -> Result<Vec<MessageId>, EngineError> {
        Ok(self
            .storage
            .list_queued_outbound_intents(group_id)?
            .into_iter()
            .filter(|record| {
                matches!(
                    record.intent,
                    SendIntent::Leave { .. } | SendIntent::StepDownAndLeave { .. }
                )
            })
            .map(|record| record.id)
            .collect())
    }

    pub(crate) fn prepare_self_remove_proposal(
        &mut self,
        group_id: &GroupId,
    ) -> Result<(TransportMessage, Vec<u8>, EpochId), EngineError> {
        // MIP-03 SelfRemove only. The legacy Remove-self flow is not exposed
        // by this engine.
        let provider = EngineOpenMlsProvider::<S>::new(&self.crypto, self.storage.mls_storage());
        let mut mls_group = self.load_mls_group(group_id)?;

        self.require_stable_send(group_id, "Leave", "leave requires Stable")?;

        // member-departure.md:23-26 — an admin must leave the admin set before
        // using SelfRemove. This is stricter than merely preserving a non-empty
        // admin set: it prevents an admin identity from departing while still
        // present in the prior epoch's admin policy.
        let self_pubkey =
            crate::app_components::admin_pubkey_from_member_id(self.identity.self_id())?;
        let admins = crate::app_components::admins_of_group(&mls_group)?;
        let i_am_admin = admins.iter().any(|k| k == &self_pubkey);
        if i_am_admin {
            return Err(EngineError::AdminCannotSelfRemove {
                group_id: group_id.clone(),
            });
        }

        let signer_kp = self.group_signer_key_pair(&mls_group)?;
        let signer = signer_kp.signer(&self.crypto);
        let proposal = mls_group
            .leave_group_via_self_remove(&provider, &signer)
            .map_err(|e| EngineError::Backend(format!("self_remove: {e:?}")))?;

        let bytes = proposal
            .tls_serialize_detached()
            .map_err(|e| EngineError::Serialize(format!("{e:?}")))?;

        let ctx = crate::group_lifecycle::build_group_context_snapshot(&mls_group, &provider)?;
        let (wrapped, bytes) = self.wrap_handshake(bytes, &ctx)?;

        Ok((wrapped, bytes, EpochId(mls_group.epoch().as_u64())))
    }

    /// Drive a durable leave request one step and report what it staged.
    /// A failure is logged and leaves the request for the next pass.
    pub(crate) fn try_auto_repropose_leave_request(&mut self, group_id: &GroupId) -> LeaveRedrive {
        match self.auto_repropose_leave_request(group_id) {
            Ok(step) => step,
            Err(err) => {
                tracing::warn!(
                    target: "cgka_engine::leave_request",
                    method = "try_auto_repropose_leave_request",
                    error_kind = crate::audit_helpers::engine_error_kind(&err),
                    "failed to re-propose durable leave request"
                );
                LeaveRedrive::Idle
            }
        }
    }

    fn auto_repropose_leave_request(
        &mut self,
        group_id: &GroupId,
    ) -> Result<LeaveRedrive, EngineError> {
        let Some(mut request) = self.load_leave_request_state(group_id)? else {
            self.leaving_groups.remove(group_id);
            return Ok(LeaveRedrive::Idle);
        };
        let group = match self.live_group_record(group_id) {
            Ok(group) => group,
            Err(EngineError::Storage(StorageError::NotFound)) => {
                self.clear_leave_request_state(group_id)?;
                return Ok(LeaveRedrive::Idle);
            }
            Err(e) => return Err(e),
        };
        if !crate::identity::local_copy_is_member(&group, self.identity.self_id()) {
            if self.has_live_covered_sibling_recovery_grant_in(self.storage.as_ref(), group_id)? {
                return Ok(LeaveRedrive::Idle);
            }
            self.clear_leave_request_state(group_id)?;
            return Ok(LeaveRedrive::Idle);
        }
        self.leaving_groups.insert(group_id.clone());

        if let Some(state) = self.epoch_manager.state(group_id)
            && !state.is_stable()
        {
            return Ok(LeaveRedrive::Idle);
        }
        let step = self.next_leave_step(group_id, &request, group.epoch)?;
        // The marker follows the selected branch: set while nothing this
        // client sends can move the leave forward, and cleared as soon as
        // something can.
        if request.blocked != step.blocked() {
            request.blocked = step.blocked();
            self.put_leave_request_state(&request)?;
            tracing::info!(
                target: "cgka_engine::leave_request",
                method = "auto_repropose_leave_request",
                blocked = request.blocked.is_some(),
                "durable leave request block state changed"
            );
        }
        match step {
            LeaveStep::AwaitingCommit | LeaveStep::Blocked(_) => return Ok(LeaveRedrive::Idle),
            LeaveStep::StepDown | LeaveStep::SelfRemove
                if self.leave_retry_delay_ms(&request, group.epoch) > 0 =>
            {
                return Ok(LeaveRedrive::Idle);
            }
            LeaveStep::StepDown => {
                self.stage_leave_step_down(group_id)?;
                return Ok(LeaveRedrive::SteppedDown);
            }
            LeaveStep::SelfRemove => {}
        }

        let (msg, proposal_bytes, proposed_epoch) = self.prepare_self_remove_proposal(group_id)?;
        request.last_proposed_epoch = Some(proposed_epoch);
        request.last_proposal = Some(msg.id.clone());
        self.record_sent_openmls_message_with_leave_request(
            &msg,
            proposal_bytes.as_slice(),
            group_id,
            proposed_epoch,
            &request,
            &[],
        )?;
        self.auto_proposal_buf.push_back(msg);
        Ok(LeaveRedrive::Proposed)
    }

    /// Where a durable leave request stands on a `Stable` epoch. An admin
    /// leaves the admin list before its SelfRemove (member-departure.md,
    /// "Behavior"). A selected branch that dropped the step-down makes the
    /// account an admin again, at whatever epoch the SelfRemove was last
    /// proposed: it steps down again while another active admin remains
    /// (mdk#3014), and the SelfRemove follows once that Commit is applied and
    /// the epoch is stable again. The last active admin cannot step down, so
    /// its leave is blocked until the selected branch changes or the user
    /// cancels it.
    pub(crate) fn next_leave_step(
        &mut self,
        group_id: &GroupId,
        request: &LeaveRequest,
        epoch: EpochId,
    ) -> Result<LeaveStep, EngineError> {
        let authority = self.capture_group_authority_facts(group_id)?;
        if authority.is_admin {
            return Ok(if authority.admin_count >= 2 {
                LeaveStep::StepDown
            } else {
                LeaveStep::Blocked(LeaveBlockReason::LastActiveAdmin)
            });
        }
        Ok(if request.last_proposed_epoch == Some(epoch) {
            LeaveStep::AwaitingCommit
        } else {
            LeaveStep::SelfRemove
        })
    }

    /// Stage the Commit that takes this account off the admin list for a
    /// pending leave, and hand it to the host to publish.
    fn stage_leave_step_down(&mut self, group_id: &GroupId) -> Result<(), EngineError> {
        let self_pubkey =
            crate::app_components::admin_pubkey_from_member_id(self.identity.self_id())?;
        let admins = self.with_mls_group(group_id, |mls_group| {
            crate::app_components::admins_of_group(mls_group)
        })?;
        let remaining: Vec<[u8; 32]> = admins
            .into_iter()
            .filter(|admin| admin != &self_pubkey)
            .collect();
        let SendResult::GroupEvolution {
            msg,
            pending,
            welcomes,
        } = self.do_send_ready_staged(
            SendIntent::UpdateAppComponents {
                group_id: group_id.clone(),
                updates: vec![cgka_traits::app_components::AppComponentData {
                    component_id: GROUP_ADMIN_POLICY_COMPONENT_ID,
                    data: crate::app_components::encode_admin_policy(&remaining)?,
                }],
            },
            0,
            PendingProposals::Keep,
            OutboundRatchetTreeMode::Inline,
        )?
        else {
            return Err(EngineError::Backend(
                "leave step-down produced no commit".into(),
            ));
        };
        self.auto_publish_buf.push_back(cgka_traits::AutoPublish {
            msg,
            pending,
            welcomes,
        });
        Ok(())
    }

    pub(crate) fn do_send_app_message(
        &mut self,
        group_id: GroupId,
        payload: Vec<u8>,
        expected_epoch: Option<EpochPin>,
        only_to_members: Option<Vec<MemberId>>,
    ) -> Result<SendResult, EngineError> {
        self.do_send_app_message_with_reinit_offer(
            group_id,
            payload,
            expected_epoch,
            only_to_members,
            None,
        )
    }

    pub(crate) fn do_send_app_message_with_reinit_offer(
        &mut self,
        group_id: GroupId,
        payload: Vec<u8>,
        expected_epoch: Option<EpochPin>,
        only_to_members: Option<Vec<MemberId>>,
        answered_offer: Option<&cgka_traits::storage::IssuedPrivateKeyPackage>,
    ) -> Result<SendResult, EngineError> {
        // Direct sending still requires Stable after convergence gating.
        self.require_stable_send(&group_id, "send", "send requires Stable")?;

        let mut mls_group = self
            .take_mls_group(&group_id)?
            .ok_or_else(|| EngineError::UnknownGroup(group_id.clone()))?;

        // The authoritative epoch is the loaded MLS state, read at the last
        // moment before encryption. `do_send` may have folded retained peer
        // commits into this send on the way here, or selected a rival branch
        // at the same epoch number, so a payload pinned to the epoch the
        // caller saw can legitimately no longer be encrypted under it. The
        // pin's identity tells the branches apart where the numbers agree.
        // Nothing has been written yet; hand the untouched group back.
        let source_epoch = EpochId(mls_group.epoch().as_u64());
        if let Some(expected) = expected_epoch
            && expected != crate::app_payload::epoch_pin(&mls_group)
        {
            self.return_unmodified_mls_group(&group_id, mls_group);
            return Err(EngineError::AppMessageEpochMismatch {
                expected: expected.epoch,
                current: source_epoch,
            });
        }
        // Checked on the epoch it is about to be encrypted under, so a send
        // retained while an Add merged reaches no member it was not for.
        if let Some(allowed) = &only_to_members
            && crate::app_components::member_account_pubkeys(&mls_group)
                .iter()
                .any(|member| !allowed.iter().any(|allowed| allowed.as_slice() == member))
        {
            self.return_unmodified_mls_group(&group_id, mls_group);
            return Err(EngineError::AppMessageNewMembers);
        }
        // Queued preparation bypasses the public send gate. Never encrypt
        // under an installed checkpoint's possibly reused sender generation,
        // even if a caller reaches this seam before maintenance is confirmed.
        if crate::maintenance::replay_rotation_required(
            self.storage.as_ref(),
            &group_id,
            &mls_group,
        )? {
            self.return_unmodified_mls_group(&group_id, mls_group);
            return Err(super::refused_transition(
                "RestoredEpoch",
                "send",
                "restored epoch requires a confirmed self update",
            ));
        }

        let app_event =
            crate::app_payload::validate_app_payload_for_sender(&payload, self.identity.self_id())?;
        // The agent text stream is retired: a client sends no stream start,
        // including one queued before an upgrade (agent-text-stream-quic-v1.md,
        // "Retirement"). Receivers still accept one from an older client.
        if app_event.kind == cgka_traits::app_event::MARMOT_APP_EVENT_KIND_AGENT_STREAM_START {
            self.return_unmodified_mls_group(&group_id, mls_group);
            return Err(EngineError::InvalidAppMessagePayload(
                "retired agent stream start".into(),
            ));
        }
        if let Err(err) = crate::reinit::validate_outbound_reinit_app_event(
            &mls_group,
            self.identity.self_id(),
            &app_event,
        ) {
            self.return_unmodified_mls_group(&group_id, mls_group);
            return Err(err);
        }
        let authority = if cgka_traits::reporting::requires_source_authority(app_event.kind) {
            Some(crate::app_payload::source_authority(
                &mls_group,
                self.identity.self_id(),
            )?)
        } else {
            None
        };
        if matches!(
            app_event.kind,
            cgka_traits::app_event::MARMOT_APP_EVENT_KIND_REVIEW
                | cgka_traits::app_event::MARMOT_APP_EVENT_KIND_REMOVE
        ) && !authority.is_some_and(|a| a.moderation_grant)
        {
            self.return_unmodified_mls_group(&group_id, mls_group);
            return Err(EngineError::InvalidAppMessagePayload(
                "group admin authority required".into(),
            ));
        }
        let own_application_stamp = OwnApplicationConvergenceStamp {
            sender: self.identity.self_id().clone(),
            source_epoch_authenticator: hex::encode(mls_group.epoch_authenticator().as_slice()),
        };
        let source_retention_seconds =
            crate::app_components::message_retention_seconds_of_group(&mls_group)?;
        let retention = cgka_traits::app_event::AppMessageRetentionDecision::new(
            app_event.created_at,
            source_retention_seconds.unwrap_or(0),
        );
        let wrap_metadata =
            GroupMessageMetadata::application(app_event.created_at, source_retention_seconds);

        // `create_message` ratchets the sender secret tree and writes it back;
        // batching the ratchet write with wrapping and sent-record persistence
        // turns two transactions into one COMMIT (one fsync under
        // `synchronous = FULL`) and closes the crash window between them.
        let signer_kp = self.group_signer_key_pair(&mls_group)?;
        let signer = signer_kp.signer(&self.crypto);
        let (wrapped, content_id) = self.storage.with_transaction(|storage| {
            let tx_provider = EngineOpenMlsProvider::<S>::new(&self.crypto, storage.mls_storage());
            let out: MlsMessageOut = mls_group
                .create_message(&tx_provider, &signer, &payload)
                .map_err(|e| EngineError::Backend(format!("create_message: {e:?}")))?;
            let out_bytes = out
                .tls_serialize_detached()
                .map_err(|e| EngineError::Serialize(format!("{e:?}")))?;
            let ctx = group_lifecycle::build_group_context_snapshot(&mls_group, &tx_provider)?;
            let wrapped = self
                .peeler
                .wrap_group_message_with_metadata(
                    &EncryptedPayload {
                        ciphertext: out_bytes.clone(),
                        aad: vec![],
                    },
                    &ctx,
                    &wrap_metadata,
                )
                .map_err(EngineError::Peeler)?;
            let wrapped = route_wrapped_group_message(wrapped, &ctx);
            let content_id = self.persist_sent_openmls_message_with_application_stamp(
                &wrapped,
                out_bytes.as_slice(),
                &group_id,
                source_epoch,
                Some(own_application_stamp),
            )?;
            if let Some(offer_record) = answered_offer {
                let private = storage.private_key_package_storage().ok_or_else(|| {
                    EngineError::Backend("private KeyPackage storage unavailable".into())
                })?;
                private.put_issued_private_key_package(offer_record)?;
            }
            // Any same-epoch user application send invalidates an active
            // sibling-recovery grant's probe baseline (`marmot#574`), forcing
            // fresh confirmation if a `recovery_welcome` arrives.
            if !cgka_traits::push_notifications::is_push_gossip_kind(app_event.kind)
                && !matches!(
                    app_event.kind,
                    crate::reinit::KIND_REINIT_KEY_PACKAGE_REQUEST
                        | crate::reinit::KIND_REINIT_KEY_PACKAGE_OFFER
                )
            {
                Self::invalidate_sibling_recovery_probe_baseline_in(storage, &group_id)?;
            }
            Ok::<_, EngineError>((wrapped, content_id))
        })?;
        self.sent_message_ids.insert(wrapped.id.clone());
        self.sent_message_ids.insert(content_id);
        self.return_mls_group(&group_id, mls_group);

        Ok(SendResult::ApplicationMessage {
            msg: wrapped,
            group_id,
            app_event_id: app_event.id,
            source_epoch,
            retention,
            authority,
            gives_way: cgka_traits::push_notifications::is_push_gossip_kind(app_event.kind),
            await_failure_projection: app_event.kind
                == cgka_traits::MARMOT_APP_EVENT_KIND_HISTORY_DELIVERY,
        })
    }
}

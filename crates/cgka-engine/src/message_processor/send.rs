//! Outbound send path for [`Engine`]: dispatch `SendIntent` and stage commits.
//!
//! Outbound intents are checked against local epoch state and unresolved
//! convergence inputs before any OpenMLS mutation.

use super::route_wrapped_group_message;
use super::{AdminLeaveEntry, LeaveRedrive, LeaveStep, OutboundQueueReason, PendingProposals};
use crate::engine::Engine;
use crate::group_lifecycle::{self};
use crate::provider::EngineOpenMlsProvider;
use cgka_traits::app_components::GROUP_ADMIN_POLICY_COMPONENT_ID;
use cgka_traits::engine::{EpochPin, OutboundWelcome, SendIntent, SendResult};
use cgka_traits::engine_state::EpochState;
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

impl<S: StorageProvider> Engine<S> {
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
        self.do_send_ready_staged(
            intent,
            reissue_attempts,
            PendingProposals::Consume,
            OutboundRatchetTreeMode::Inline,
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
        let group_id = super::send_intent_group_id(&intent).clone();
        if self.storage.disband_tombstone(&group_id)?.is_some() {
            return Err(EngineError::InvalidTransition(
                cgka_traits::engine_state::InvalidTransition {
                    from: "Disbanded",
                    to: crate::audit_helpers::send_intent_kind_str(&intent),
                    reason: "Disbanded is terminal",
                },
            ));
        }
        if self.has_reinit_tombstone(&group_id)? {
            return Err(EngineError::InvalidTransition(
                cgka_traits::engine_state::InvalidTransition {
                    from: "Reinitialized",
                    to: crate::audit_helpers::send_intent_kind_str(&intent),
                    reason: "Reinitialized is terminal",
                },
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
        if group.as_ref().is_some_and(|group| group.removed) {
            return Err(EngineError::InvalidTransition(
                cgka_traits::engine_state::InvalidTransition {
                    from: "Removed",
                    to: crate::audit_helpers::send_intent_kind_str(&intent),
                    reason: "local group copy is marked removed (self-evicted)",
                },
            ));
        }
        // Queued drains call this method directly, bypassing `do_send`.
        // Recheck the durable lifecycle marker here so no outbound work can
        // escape an `Unrecoverable` halt after restart.
        if self.sync_unrecoverable_halt_from_record(&group_id, group.as_ref()) {
            // Same condition and same typed error as the `validate_send_acceptance`
            // gate (mdk#1177): a drain reaching a halted group must not report it
            // differently just because it bypassed `do_send`.
            return Err(EngineError::GroupUnrecoverableRepairRequired { group_id });
        }
        // Queued-intent drains call this method directly. A disband request or
        // inbound terminal candidate can arrive after an ordinary intent was
        // queued, so the durable gate must be repeated here before dispatch.
        if self.disbanding_in_progress(&group_id)? {
            return Err(EngineError::InvalidTransition(
                cgka_traits::engine_state::InvalidTransition {
                    from: "Disbanding",
                    to: crate::audit_helpers::send_intent_kind_str(&intent),
                    reason: "disband requested or awaiting convergence",
                },
            ));
        }
        if self.reinitializing_in_progress(&group_id)? {
            return Err(EngineError::InvalidTransition(
                cgka_traits::engine_state::InvalidTransition {
                    from: "Reinitializing",
                    to: crate::audit_helpers::send_intent_kind_str(&intent),
                    reason: "reinit staged or awaiting convergence",
                },
            ));
        }
        self.resume_unfinished_staging_cleanup(&group_id)?;
        // Retain the intent behind every own group evolution through the
        // rewind horizon, so a supersession can re-issue it
        // (mdk#1734). The baseline is read before staging so it describes the
        // state the caller was looking at.
        let recording = self.own_commit_recording(&intent)?;
        let retained_intent = recording.as_ref().map(|_| intent.clone());
        let source_epoch = group.as_ref().map(|group| group.epoch).unwrap_or_default();
        let result = match intent {
            SendIntent::AppMessage {
                group_id,
                payload,
                expected_epoch,
                only_to_members,
            } => self.do_send_app_message(group_id, payload, expected_epoch, only_to_members),
            SendIntent::Invite {
                group_id,
                key_packages,
                initial_admins,
            } => self.do_send_member_adds(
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
                self.do_send_member_adds(
                    group_id,
                    Vec::new(),
                    Vec::new(),
                    members,
                    OutboundRatchetTreeMode::Inline,
                    None,
                )
            }
            SendIntent::ResyncMember {
                group_id,
                member,
                key_packages,
            } => {
                if member == *self.identity.self_id() {
                    return Err(EngineError::Other(
                        "use SendIntent::SelfUpdate to refresh the local member's own leaves"
                            .into(),
                    ));
                }
                if key_packages.is_empty() {
                    return Err(EngineError::Other(
                        "member re-sync requires at least one KeyPackage".into(),
                    ));
                }
                self.do_send_member_adds(
                    group_id,
                    key_packages,
                    Vec::new(),
                    Vec::new(),
                    OutboundRatchetTreeMode::Inline,
                    Some(member),
                )
            }
            SendIntent::RemoveMembers { group_id, members } => {
                self.do_send_remove_members(group_id, members)
            }
            SendIntent::AddOwnAccountDevices {
                group_id,
                siblings,
                forwarded,
            } => self.add_own_devices_with_ratchet_tree_mode(
                group_id,
                siblings,
                forwarded,
                ratchet_tree_mode,
            ),
            SendIntent::RemoveOwnAccountDevices {
                group_id,
                leaf_signature_keys,
            } => self.do_send_remove_own_account_devices(group_id, leaf_signature_keys),
            SendIntent::Leave { group_id } => self.do_send_leave(group_id),
            // The drain reaching an admin's leave that `do_send` queued behind
            // earlier intents. Kept whole so no path can send it as a plain
            // Leave from an admin.
            SendIntent::StepDownAndLeave { group_id } => {
                match self.do_request_admin_leave(&group_id, AdminLeaveEntry::Prepare)? {
                    Some(requested) => Ok(requested),
                    None => self.do_send_leave(group_id),
                }
            }
            SendIntent::SelfUpdate { group_id } => self.do_send_self_update(group_id),
            SendIntent::UpdateAppComponents { group_id, updates } => match pending_proposals {
                PendingProposals::Consume => self.do_send_update_app_components(group_id, updates),
                PendingProposals::Keep => {
                    self.do_send_isolated_app_component_updates(group_id, updates)
                }
            },
            SendIntent::ReplaceDeviceEntry {
                group_id,
                slot,
                expected,
                entry,
            } => self.do_send_replace_device_entry(group_id, slot, *expected, *entry),
            SendIntent::ReplaceAccountEntry {
                group_id,
                expected,
                entry,
            } => self.do_send_replace_account_entry(group_id, *expected, *entry),
            SendIntent::UpdateGroupData {
                group_id,
                name,
                description,
            } => self.do_send_update_group_data(group_id, name, description),
            SendIntent::EnableDisbanding { group_id } => self.do_enable_group_disbanding(group_id),
            SendIntent::EnableAccountDevices { group_id } => {
                self.do_enable_account_devices(group_id)
            }
            SendIntent::LinkDevice {
                group_id,
                key_package,
                roster_update,
                deliver_until,
            } => self.do_send_link_device(group_id, key_package, roster_update, deliver_until),
            SendIntent::UnlinkDevice {
                group_id,
                leaf_signature_key,
                roster_update,
            } => self.do_send_unlink_device(group_id, leaf_signature_key, roster_update),
            SendIntent::RecordRemovedSlot {
                group_id,
                roster_update,
            } => self.do_send_record_removed_slot(group_id, roster_update),
            SendIntent::ImportDeviceGroupRejections {
                group_id,
                roster_update,
            } => self.do_send_import_device_group_rejections(group_id, roster_update),
            SendIntent::MarkDeviceGroupMoved {
                group_id,
                slot,
                expected,
            } => self.do_send_mark_device_group_moved(group_id, slot, *expected),
            SendIntent::Disband { group_id } => self.do_request_disband(group_id),
        };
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

    fn do_send_member_adds(
        &mut self,
        group_id: GroupId,
        key_packages: Vec<cgka_traits::engine::KeyPackage>,
        initial_admins: Vec<MemberId>,
        recovery_sources: Vec<cgka_traits::group_recovery::GroupMemberRecovery>,
        ratchet_tree_mode: OutboundRatchetTreeMode,
        resync_target: Option<MemberId>,
    ) -> Result<SendResult, EngineError> {
        let include_ratchet_tree = ratchet_tree_mode == OutboundRatchetTreeMode::Inline;
        if !include_ratchet_tree && !recovery_sources.is_empty() {
            return Err(EngineError::Other(
                "member recovery commits always use inline ratchet tree delivery".into(),
            ));
        }
        self.epoch_manager.ensure_pending_space()?;
        // Load group + require Stable.
        let provider = EngineOpenMlsProvider::<S>::new(&self.crypto, self.storage.mls_storage());
        let mut mls_group = self.load_mls_group(&group_id)?;

        if let Some(state) = self.epoch_manager.state(&group_id)
            && !matches!(state, EpochState::Stable { .. })
        {
            return Err(EngineError::InvalidTransition(
                cgka_traits::engine_state::InvalidTransition {
                    from: state.name(),
                    to: "Invite",
                    reason: "invite requires Stable",
                },
            ));
        }
        // Ordinary invitations remain admin-only. Recovery authorizes every
        // exact target below through the shared member-edit classifier, then
        // authorizes the complete staged Commit through the replay gate.
        if recovery_sources.is_empty() {
            crate::app_components::require_admin(&mls_group, &group_id, self.identity.self_id())?;
        }

        // Source-bound grants are checked against this exact pre-staging MLS
        // state, with no await between validation and staging. Replacing only
        // these leaves preserves siblings and the account-level admin policy.
        let mut removals = Vec::with_capacity(recovery_sources.len());
        let mut seen_leaves = HashSet::with_capacity(recovery_sources.len());
        for recovery in &recovery_sources {
            let source = &recovery.source;
            if !seen_leaves.insert(source.leaf_index) {
                return Err(EngineError::GroupRecoverySourceMismatch { group_id });
            }
            removals.push(openmls::prelude::LeafNodeIndex::new(source.leaf_index));
        }

        // Validate capabilities (same rule as create_group — see Risk #1
        // capability doc). The group's required capabilities cover required MLS
        // primitives and required app components; additionally fold in the
        // per-member role capabilities the agent-text-stream-QUIC component's
        // `required_member_roles` mask demands (#177,
        // agent-text-stream-quic-v1.md): a client MUST NOT invite a member whose
        // KeyPackage does not advertise every required role capability.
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
        let mut required = existing.required_capabilities.clone();
        crate::capability_manager::merge_capabilities(
            &mut required,
            &crate::capability_manager::required_role_capabilities_from_group(&mls_group),
        );
        // A device already in the group is skipped rather than added again:
        // its new leaf would repeat a signature key, and OpenMLS refuses the
        // whole Commit. So is a second package from one device in this invite.
        let current_members = crate::group_lifecycle::marmot_members(&mls_group);
        let mut signature_keys = current_members
            .iter()
            .map(|member| member.credential.clone())
            .collect::<HashSet<_>>();
        // A re-sync replaces each of the target's leaves whose device signs a
        // fresh KeyPackage, by value in one Commit: that device's signature
        // key leaves the dedupe set so its first package goes through, and
        // its old leaf is removed by the same Commit.
        let mut resync_leaves = std::collections::HashMap::new();
        if let Some(target) = &resync_target {
            for member in mls_group.members() {
                if crate::identity::validated_member_id(&member.credential)? == *target {
                    resync_leaves.insert(member.signature_key, member.index);
                }
            }
            if resync_leaves.is_empty() {
                return Err(EngineError::UnknownMember {
                    group_id,
                    member: target.clone(),
                });
            }
            for signature_key in resync_leaves.keys() {
                signature_keys.remove(signature_key);
            }
        }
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
            if let Some(target) = &resync_target
                && crate::identity::validated_member_id_of_leaf(parsed.leaf_node())? != *target
            {
                return Err(EngineError::Other(
                    "member re-sync KeyPackages must belong to the re-synced member".into(),
                ));
            }
            let signature_key = parsed.leaf_node().signature_key().as_slice();
            if !signature_keys.insert(signature_key.to_vec()) {
                continue;
            }
            if let Some(leaf) = resync_leaves.get(signature_key) {
                removals.push(*leaf);
            }
            if kp.protocol_profile != existing.protocol_profile {
                return Err(EngineError::InvalidAccountIdentityProof(format!(
                    "cannot invite a {:?} KeyPackage into a {:?} group",
                    kp.protocol_profile, existing.protocol_profile
                )));
            }
            let had = crate::capabilities::capabilities_of_key_package(&parsed);
            let missing = required.missing_from(&had);
            if !missing.is_empty() {
                return Err(EngineError::MissingRequiredCapabilities {
                    required: Box::new(required),
                    had: Box::new(had),
                });
            }
            crate::account_identity_proof::validate_leaf_satisfies_group_state_account_proofs(
                &mls_group,
                parsed.leaf_node(),
                parsed.ciphersuite(),
                crate::account_identity_proof::ProofScope::Local,
                "invite KeyPackage",
            )?;
            source_kps.push(kp);
            parsed_kps.push(parsed);
        }
        // Recovery deliberately reuses the exact removed device's signer.
        // Never apply ordinary-invite deduplication to these authenticated
        // replacements: every grant must be validated and staged in full.
        for recovery in &recovery_sources {
            parsed_kps.push(self.validate_recovery_for_group(
                &group_id,
                &mls_group,
                existing.protocol_profile,
                &required,
                recovery,
            )?);
        }
        if parsed_kps.is_empty() {
            return Err(EngineError::Other(
                "the invite adds no device: each one is already in the group".into(),
            ));
        }
        if resync_target.is_some() && removals.is_empty() {
            return Err(EngineError::Other(
                "member re-sync needs a fresh KeyPackage from a device already in the group".into(),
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
        let key_packages = source_kps;

        let mut resulting_admins = Vec::new();
        let mut granted_admin_ids = Vec::new();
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
            let current_admins = crate::app_components::admins_of_group(&mls_group)?;
            resulting_admins = current_admins.clone();
            let mut seen_grants = HashSet::new();
            for admin in &initial_admins {
                crate::identity::validate_credential_identity(admin.as_slice())?;
                let pk = crate::app_components::admin_pubkey_from_member_id(admin)?;
                if !invitee_ids.iter().any(|id| id == admin) {
                    return Err(EngineError::Other(
                        "initial admin must be among the invited members".into(),
                    ));
                }
                if !seen_grants.insert(pk) {
                    continue;
                }
                if resulting_admins.iter().any(|existing| existing == &pk) {
                    continue;
                }
                resulting_admins.push(pk);
                granted_admin_ids.push(admin.clone());
            }
        }

        let pre_commit_epoch = EpochId(mls_group.epoch().as_u64());
        let pre_commit_ctx =
            crate::group_lifecycle::build_group_context_snapshot(&mls_group, &provider)?;
        // A recovery or re-sync removes leaves, so hydration preserves its
        // staged commit unless this descriptor proves nothing was published.
        let mut recovery_evolution = if !recovery_sources.is_empty() {
            Some(self.prepare_member_recovery(&group_id, &mls_group, &recovery_sources)?)
        } else if let Some(target) = &resync_target {
            Some(self.prepare_member_resync(&group_id, &mls_group, target)?)
        } else {
            None
        };
        let mut pending_commit_guard = self.arm_pending_commit_guard(group_id.clone());
        if let Some(evolution) = &recovery_evolution {
            pending_commit_guard.set_recovery_evolution(evolution.id.clone());
        }
        if !recovery_sources.is_empty() {
            crate::test_crash_hooks::pause_if_requested("recovery_after_preparing");
            // Persistence may cross an expiry boundary. No OpenMLS mutation
            // is allowed until this final freshness check has passed.
            if recovery_sources
                .iter()
                .any(|recovery| recovery.expires_at <= self.wall_clock.now().0)
            {
                pending_commit_guard.rollback_recovery()?;
                return Err(EngineError::GroupRecoverySourceMismatch { group_id });
            }
        }

        // Stage the add-members commit. Publish-before-apply keeps
        // `mls_group` at the pre-commit epoch with the staged commit attached.
        // Wrap reads exporter from the still-current (pre-stage) epoch,
        // which is the right key for receivers to derive when peeling
        // (they're at the same pre-commit epoch when they decrypt the
        // wrap; only after they apply the inner commit do they advance).
        // Replacements use the own-account primitive: atomic by-value
        // Remove+Add, with no proposal-store consumption or policy changes.
        // Ordinary invitations retain their add-only/admin-grant paths.
        let (commit_out, welcome_out) = if !removals.is_empty() {
            // Preparing already owns this attempt. A kill inside OpenMLS
            // staging leaves either the original state or a complete
            // pending commit that hydration can atomically abandon.
            let (commit, welcome) = self.storage.with_transaction(|_| {
                self.stage_member_edits(&mut mls_group, &provider, &parsed_kps, &removals)
            })?;
            (
                commit,
                welcome.ok_or_else(|| {
                    EngineError::Backend("member recovery produced no Welcome".into())
                })?,
            )
        } else if granted_admin_ids.is_empty() {
            // OpenMLS's `add_members`, whose UpdatePath tags this device's
            // leaf when the leaf needs a tag.
            let leaf_node_parameters = self.own_commit_leaf_parameters(&mls_group, &[])?;
            let signer = self.signer_for_ciphersuite(mls_group.ciphersuite())?;
            let force_update_path = add_forces_update_path(&mls_group);
            let bundle = mls_group
                .commit_builder()
                .consume_proposal_store(include_ratchet_tree)
                .propose_adds(parsed_kps.iter().cloned())
                .force_self_update(force_update_path)
                .leaf_node_parameters(leaf_node_parameters)
                .load_psks(provider.storage())
                .map_err(|e| EngineError::Backend(format!("add_members load_psks: {e:?}")))?
                .use_ratchet_tree_extension(include_ratchet_tree)
                .build(provider.crypto(), &signer, |_| true)
                .map_err(|e| EngineError::Backend(format!("add_members build: {e:?}")))?
                .stage_commit(&provider)
                .map_err(|e| EngineError::Backend(format!("add_members stage: {e:?}")))?;
            let welcome_out = bundle
                .to_welcome_msg()
                .ok_or_else(|| EngineError::Backend("add_members produced no Welcome".into()))?;
            (bundle.into_commit(), welcome_out)
        } else {
            let admin_updates = vec![Proposal::AppDataUpdate(Box::new(
                AppDataUpdateProposal::update(
                    GROUP_ADMIN_POLICY_COMPONENT_ID,
                    crate::app_components::encode_admin_policy(&resulting_admins)?,
                ),
            ))];
            let (commit_out, welcome_out) = self
                .stage_commit_with_app_data_updates_with_ratchet_tree(
                    &mut mls_group,
                    &provider,
                    Vec::new(),
                    parsed_kps.clone(),
                    admin_updates,
                    "invite",
                    include_ratchet_tree,
                )?;
            let welcome_out = welcome_out.ok_or_else(|| {
                EngineError::Backend("invite-with-admin produced no Welcome".into())
            })?;
            (commit_out, welcome_out)
        };
        let own_leaf_index = mls_group.own_leaf_index();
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
        crate::commit_class::authorize_own_staged_commit(
            &mls_group,
            &group_id,
            self.identity.self_id(),
            staged_commit,
        )?;
        crate::app_components::validate_current_profile_invariants_for_staged_commit(
            &mls_group,
            staged_commit,
            own_leaf_index,
        )?;
        crate::account_identity_proof::validate_staged_commit_account_identity_proofs(
            staged_commit,
            &mls_group,
            self.identity.self_id(),
            mls_group.ciphersuite(),
        )?;
        if !granted_admin_ids.is_empty() || !removals.is_empty() {
            crate::app_components::validate_admin_leaf_coupling_for_staged_commit(
                &mls_group,
                &group_id,
                staged_commit,
            )?;
            crate::app_components::validate_app_component_integrity_for_staged_commit(
                &mls_group,
                &group_id,
                staged_commit,
            )?;
        }

        let commit_bytes = commit_out
            .tls_serialize_detached()
            .map_err(|e| EngineError::Serialize(format!("{e:?}")))?;
        let split_welcome = crate::welcome_split::SplitWelcome::from_mls_message(&welcome_out)?;

        let commit_msg = self
            .peeler
            .wrap_group_message(
                &EncryptedPayload {
                    ciphertext: commit_bytes.clone(),
                    aad: vec![],
                },
                &pre_commit_ctx,
            )
            .map_err(EngineError::Peeler)?;
        let commit_msg = route_wrapped_group_message(commit_msg, &pre_commit_ctx);
        let welcomes = self.wrap_staged_welcomes(
            &commit_msg.id,
            &mls_group,
            &split_welcome,
            &key_packages,
            &recovery_sources,
            &parsed_kps,
        )?;
        crate::capability_manager::check_key_package_profiles(
            self.storage.as_ref(),
            &group_id,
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
        if !removals.is_empty() {
            // Unlike an Add-only invite, the old target leaf must disappear
            // from the pending projection even when its account has siblings.
            let removed: HashSet<_> = removals.iter().map(|leaf| leaf.u32()).collect();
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
            group_record.members =
                crate::group_lifecycle::projected_members_with_pending(&mls_group, &parsed_kps)?;
        }

        // Validate Stable + allocate PendingStateRef before committing any
        // durable rows so a pending-state failure leaves no orphaned SQLite
        // Sent commit, staged Welcomes, or projected group record.
        let prior_epoch = EpochId(mls_group.epoch().as_u64());
        let new_epoch = EpochId(prior_epoch.0.saturating_add(1));
        let staged_ratchet_tree_blob = if !include_ratchet_tree {
            let mut added_leaves = Vec::with_capacity(parsed_kps.len());
            for (source_kp, parsed_kp) in key_packages.iter().zip(&parsed_kps) {
                let kp_ref = crate::key_package::key_package_ref(parsed_kp)?;
                let kp_event_id = source_kp
                    .source
                    .as_ref()
                    .map(|src| src.event_id.clone())
                    .unwrap_or_else(|| MessageId::new(kp_ref.as_slice().to_vec()));
                let member_id =
                    crate::identity::validated_member_id_of_leaf(parsed_kp.leaf_node())?;
                added_leaves.push(crate::ratchet_tree_custody::StagedAddedLeafInput {
                    invitee_identity: member_id.as_slice().to_vec(),
                    key_package_event_id: kp_event_id,
                    leaf_signature_key: parsed_kp.leaf_node().signature_key().as_slice().to_vec(),
                    is_own_device: false,
                });
            }
            Some(
                crate::ratchet_tree_custody::build_blob_and_custody_from_staged_commit(
                    &self.crypto,
                    &group_id,
                    pre_commit_epoch,
                    new_epoch,
                    Some(commit_msg.id.clone()),
                    &mls_group,
                    staged_commit,
                    &added_leaves,
                    self.wall_clock.now().0,
                )?,
            )
        } else {
            None
        };
        let staged =
            cgka_traits::engine_state::StagedCommitHandle::from_bytes(group_id.as_slice().to_vec());
        let prepared_pending = self.epoch_manager.prepare_pending(
            group_id.clone(),
            prior_epoch,
            new_epoch,
            staged,
            crate::epoch_manager::PendingKind::GroupEvolution,
            self.current_audit_context.clone(),
        )?;
        let pending_ref = prepared_pending.pending_ref();

        if let Some(evolution) = recovery_evolution.as_mut() {
            // Retain ownership before writing the signed-message row. A crash
            // at either boundary can then retire every unexposed artifact.
            evolution.signed_message_id = Some(commit_msg.id.clone());
            if let Err(error) = self.maintenance_storage()?.put_group_evolution(evolution) {
                pending_commit_guard.rollback_recovery()?;
                return Err(error.into());
            }
        }
        // These artifacts have no publication owner until staging returns.
        // A late Welcome or group-projection failure must roll them back as
        // one durable unit; the pending-commit guard separately clears MLS.
        let ratchet_tree_pending = staged_ratchet_tree_blob
            .as_ref()
            .map(|(blob, _)| blob.pending_ref());
        let (welcomes, content_id) = self.storage.with_transaction(|storage| {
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
            let welcomes = self.persist_staged_welcomes_with_ratchet_tree(
                welcomes,
                &group_id,
                &commit_msg.id,
                pre_commit_epoch,
                None,
                ratchet_tree_pending,
            )?;
            storage.put_group_keeping_roster(&group_record)?;
            Ok::<_, EngineError>((welcomes, content_id))
        })?;

        if recovery_evolution.is_some() {
            crate::test_crash_hooks::pause_if_requested("recovery_after_staging");
        }

        // A re-sync stays Preparing until its first fanout is bound with its
        // sealed Welcomes; recovery restores its own Welcomes from Prepared.
        if let Some(evolution) = recovery_evolution
            .as_mut()
            .filter(|_| !recovery_sources.is_empty())
        {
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
        self.invalidate_deferred_peel_candidate_cache(&group_id);
        self.epoch_manager.commit_pending(prepared_pending);
        self.audit_group(
            &group_id,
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
        self.track_pending_origin_commit(pending_ref, commit_msg.id.clone());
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
            let source_kp = if index < key_packages.len() {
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

    /// Measure an inline invite's `OutboundWelcome`s inside a rolled-back
    /// transaction (zero durable SQLite, OpenMLS, cache, or `epoch_manager`
    /// mutations), returning `(welcomes, all_invitees_support_0xf2e1)`.
    pub fn measure_inline_invite_welcomes(
        &self,
        group_id: &GroupId,
        key_packages: Vec<cgka_traits::engine::KeyPackage>,
        initial_admins: Vec<MemberId>,
    ) -> Result<(Vec<OutboundWelcome>, bool), EngineError> {
        enum DryExit {
            Measured(Vec<OutboundWelcome>, bool),
            Storage(StorageError),
            Engine(EngineError),
        }
        impl From<StorageError> for DryExit {
            fn from(error: StorageError) -> Self {
                Self::Storage(error)
            }
        }
        let existing = self.live_group_record(group_id)?;
        let res = self
            .storage
            .with_transaction(|storage| -> Result<(), DryExit> {
                let provider = EngineOpenMlsProvider::<S>::new(&self.crypto, storage.mls_storage());
                let mut mls_group = self
                    .load_mls_group_in(storage.mls_storage(), group_id)
                    .map_err(DryExit::Engine)?
                    .ok_or_else(|| DryExit::Engine(EngineError::UnknownGroup(group_id.clone())))?;
                crate::app_components::require_admin(&mls_group, group_id, self.identity.self_id())
                    .map_err(DryExit::Engine)?;
                let mut required = existing.required_capabilities.clone();
                crate::capability_manager::merge_capabilities(
                    &mut required,
                    &crate::capability_manager::required_role_capabilities_from_group(&mls_group),
                );
                let current_members = crate::group_lifecycle::marmot_members(&mls_group);
                let mut signature_keys = current_members
                    .iter()
                    .map(|member| member.credential.clone())
                    .collect::<HashSet<_>>();
                let mut source_kps = Vec::with_capacity(key_packages.len());
                let mut parsed_kps = Vec::with_capacity(key_packages.len());
                for kp in key_packages {
                    let parsed = self.parse_key_package(&kp).map_err(DryExit::Engine)?;
                    if parsed.ciphersuite() != mls_group.ciphersuite() {
                        return Err(DryExit::Engine(EngineError::UnsupportedCiphersuite {
                            got: u16::from(parsed.ciphersuite()),
                            required: u16::from(mls_group.ciphersuite()),
                        }));
                    }
                    if !signature_keys
                        .insert(parsed.leaf_node().signature_key().as_slice().to_vec())
                    {
                        continue;
                    }
                    if kp.protocol_profile != existing.protocol_profile {
                        return Err(DryExit::Engine(EngineError::InvalidAccountIdentityProof(
                            format!(
                                "cannot invite a {:?} KeyPackage into a {:?} group",
                                kp.protocol_profile, existing.protocol_profile
                            ),
                        )));
                    }
                    let had = crate::capabilities::capabilities_of_key_package(&parsed);
                    if !required.missing_from(&had).is_empty() {
                        return Err(DryExit::Engine(EngineError::MissingRequiredCapabilities {
                            required: Box::new(required),
                            had: Box::new(had),
                        }));
                    }
                    crate::account_identity_proof::validate_leaf_satisfies_group_state_account_proofs(
                        &mls_group,
                        parsed.leaf_node(),
                        parsed.ciphersuite(),
                        crate::account_identity_proof::ProofScope::Local,
                        "invite KeyPackage",
                    )
                    .map_err(DryExit::Engine)?;
                    source_kps.push(kp);
                    parsed_kps.push(parsed);
                }
                if parsed_kps.is_empty() {
                    return Err(DryExit::Engine(EngineError::Other(
                        "the invite adds no device: each one is already in the group".into(),
                    )));
                }
                let all_support = parsed_kps.iter().all(
                    crate::ratchet_tree_custody::mls_key_package_supports_ratchet_tree_reference,
                );
                let mut resulting_admins = Vec::new();
                let mut granted_admin_ids = Vec::new();
                if !initial_admins.is_empty() {
                    let mut invitee_ids = Vec::with_capacity(parsed_kps.len());
                    for kp in &parsed_kps {
                        let id = crate::identity::validated_member_id_of_leaf(kp.leaf_node())
                            .map_err(DryExit::Engine)?;
                        if !current_members.iter().any(|member| member.id == id) {
                            invitee_ids.push(id);
                        }
                    }
                    resulting_admins = crate::app_components::admins_of_group(&mls_group)
                        .map_err(DryExit::Engine)?;
                    let mut seen_grants = HashSet::new();
                    for admin in &initial_admins {
                        crate::identity::validate_credential_identity(admin.as_slice())
                            .map_err(DryExit::Engine)?;
                        let pk = crate::app_components::admin_pubkey_from_member_id(admin)
                            .map_err(DryExit::Engine)?;
                        if !invitee_ids.iter().any(|id| id == admin) {
                            return Err(DryExit::Engine(EngineError::Other(
                                "initial admin must be among the invited members".into(),
                            )));
                        }
                        if !seen_grants.insert(pk) || resulting_admins.contains(&pk) {
                            continue;
                        }
                        resulting_admins.push(pk);
                        granted_admin_ids.push(admin.clone());
                    }
                }
                let pre_commit_ctx =
                    crate::group_lifecycle::build_group_context_snapshot(&mls_group, &provider)
                        .map_err(DryExit::Engine)?;
                let (commit_out, welcome_out) = if granted_admin_ids.is_empty() {
                    let leaf_node_parameters = self
                        .own_commit_leaf_parameters(&mls_group, &[])
                        .map_err(DryExit::Engine)?;
                    let signer = self
                        .signer_for_ciphersuite(mls_group.ciphersuite())
                        .map_err(DryExit::Engine)?;
                    let force_update_path = add_forces_update_path(&mls_group);
                    let bundle = mls_group
                        .commit_builder()
                        .propose_adds(parsed_kps.iter().cloned())
                        .force_self_update(force_update_path)
                        .leaf_node_parameters(leaf_node_parameters)
                        .load_psks(provider.storage())
                        .map_err(|e| {
                            DryExit::Engine(EngineError::Backend(format!(
                                "measure load_psks: {e:?}"
                            )))
                        })?
                        .use_ratchet_tree_extension(true)
                        .build(provider.crypto(), &signer, |_| true)
                        .map_err(|e| {
                            DryExit::Engine(EngineError::Backend(format!("measure build: {e:?}")))
                        })?
                        .stage_commit(&provider)
                        .map_err(|e| {
                            DryExit::Engine(EngineError::Backend(format!("measure stage: {e:?}")))
                        })?;
                    let welcome_out = bundle.to_welcome_msg().ok_or_else(|| {
                        DryExit::Engine(EngineError::Backend(
                            "measure invite produced no Welcome".into(),
                        ))
                    })?;
                    (bundle.into_commit(), welcome_out)
                } else {
                    let admin_updates = vec![Proposal::AppDataUpdate(Box::new(
                        AppDataUpdateProposal::update(
                            GROUP_ADMIN_POLICY_COMPONENT_ID,
                            crate::app_components::encode_admin_policy(&resulting_admins)
                                .map_err(DryExit::Engine)?,
                        ),
                    ))];
                    let (commit_out, welcome_opt) = self
                        .stage_commit_with_app_data_updates_with_ratchet_tree(
                            &mut mls_group,
                            &provider,
                            Vec::new(),
                            parsed_kps.clone(),
                            admin_updates,
                            "measure_invite",
                            true,
                        )
                        .map_err(DryExit::Engine)?;
                    (
                        commit_out,
                        welcome_opt.ok_or_else(|| {
                            DryExit::Engine(EngineError::Backend(
                                "measure invite-with-admin produced no Welcome".into(),
                            ))
                        })?,
                    )
                };
                let commit_bytes = commit_out
                    .tls_serialize_detached()
                    .map_err(|e| DryExit::Engine(EngineError::Serialize(format!("{e:?}"))))?;
                let split_welcome =
                    crate::welcome_split::SplitWelcome::from_mls_message(&welcome_out)
                        .map_err(DryExit::Engine)?;
                let commit_msg = self
                    .peeler
                    .wrap_group_message(
                        &EncryptedPayload {
                            ciphertext: commit_bytes,
                            aad: vec![],
                        },
                        &pre_commit_ctx,
                    )
                    .map_err(|e| DryExit::Engine(EngineError::Peeler(e)))?;
                let commit_msg = route_wrapped_group_message(commit_msg, &pre_commit_ctx);
                let wrapped = self
                    .wrap_staged_welcomes(
                        &commit_msg.id,
                        &mls_group,
                        &split_welcome,
                        &source_kps,
                        &[],
                        &parsed_kps,
                    )
                    .map_err(DryExit::Engine)?;
                let _ = mls_group.clear_pending_commit(provider.storage());
                let welcomes = wrapped.into_iter().map(|w| w.welcome).collect();
                Err(DryExit::Measured(welcomes, all_support))
            });
        match res {
            Err(DryExit::Measured(welcomes, all_support)) => Ok((welcomes, all_support)),
            Err(DryExit::Storage(err)) => Err(err.into()),
            Err(DryExit::Engine(err)) => Err(err),
            Ok(()) => Err(EngineError::Backend(
                "dry invite measurement exited without result".into(),
            )),
        }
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

        if let Some(state) = self.epoch_manager.state(&group_id)
            && !matches!(state, EpochState::Stable { .. })
        {
            return Err(EngineError::InvalidTransition(
                cgka_traits::engine_state::InvalidTransition {
                    from: state.name(),
                    to: "RemoveMembers",
                    reason: "remove members requires Stable",
                },
            ));
        }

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
        let commit_out = if resulting_admins.len() == admins.len() {
            // No admin loses their last leaf: a plain Remove commit carries
            // the admin set forward unchanged.
            // OpenMLS's `remove_members`, whose UpdatePath tags this
            // device's leaf when the leaf needs a tag.
            let leaf_node_parameters = self.own_commit_leaf_parameters(&mls_group, &[])?;
            let signer = self.signer_for_ciphersuite(mls_group.ciphersuite())?;
            mls_group
                .commit_builder()
                .propose_removals(leaf_indices.iter().copied())
                .leaf_node_parameters(leaf_node_parameters)
                .load_psks(provider.storage())
                .map_err(|e| EngineError::Backend(format!("remove_members load_psks: {e:?}")))?
                .build(provider.crypto(), &signer, |_| true)
                .map_err(|e| EngineError::Backend(format!("remove_members build: {e:?}")))?
                .stage_commit(&provider)
                .map_err(|e| EngineError::Backend(format!("remove_members stage: {e:?}")))?
                .into_commit()
        } else {
            // Couple an admin-policy update dropping the de-leafed admin keys
            // into the same commit. The AdminDepletion guard above ensures
            // `resulting_admins` is non-empty here.
            let admin_update = Proposal::AppDataUpdate(Box::new(AppDataUpdateProposal::update(
                GROUP_ADMIN_POLICY_COMPONENT_ID,
                crate::app_components::encode_admin_policy(&resulting_admins)?,
            )));
            self.stage_commit_with_app_data_updates(
                &mut mls_group,
                &provider,
                leaf_indices,
                Vec::new(),
                vec![admin_update],
                "remove_members",
            )?
            .0
        };

        let staged_commit = mls_group
            .pending_commit()
            .ok_or_else(|| EngineError::Backend("remove produced no pending commit".into()))?;
        crate::commit_class::authorize_own_staged_commit(
            &mls_group,
            &group_id,
            self.identity.self_id(),
            staged_commit,
        )?;
        crate::app_components::validate_admin_leaf_coupling_for_staged_commit(
            &mls_group,
            &group_id,
            staged_commit,
        )?;
        crate::app_components::validate_app_component_integrity_for_staged_commit(
            &mls_group,
            &group_id,
            staged_commit,
        )?;
        crate::account_identity_proof::validate_staged_commit_account_identity_proofs(
            staged_commit,
            &mls_group,
            self.identity.self_id(),
            mls_group.ciphersuite(),
        )?;
        crate::app_components::validate_current_profile_invariants_for_staged_commit(
            &mls_group,
            staged_commit,
            mls_group.own_leaf_index(),
        )?;

        let commit_bytes = commit_out
            .tls_serialize_detached()
            .map_err(|e| EngineError::Serialize(format!("{e:?}")))?;
        let commit_msg = self
            .peeler
            .wrap_group_message(
                &EncryptedPayload {
                    ciphertext: commit_bytes.clone(),
                    aad: vec![],
                },
                &pre_commit_ctx,
            )
            .map_err(EngineError::Peeler)?;
        let commit_msg = route_wrapped_group_message(commit_msg, &pre_commit_ctx);

        let mut group_record = existing;
        group_record
            .members
            .retain(|member| !target_set.contains(&member.id));
        let prior_epoch = EpochId(mls_group.epoch().as_u64());
        let new_epoch = EpochId(prior_epoch.0.saturating_add(1));
        let staged =
            cgka_traits::engine_state::StagedCommitHandle::from_bytes(group_id.as_slice().to_vec());
        let prepared_pending = self.epoch_manager.prepare_pending(
            group_id.clone(),
            prior_epoch,
            new_epoch,
            staged,
            crate::epoch_manager::PendingKind::GroupEvolution,
            self.current_audit_context.clone(),
        )?;
        let pending_ref = prepared_pending.pending_ref();
        self.record_sent_openmls_message_with_group(
            &commit_msg,
            commit_bytes.as_slice(),
            &group_record,
            pre_commit_epoch,
        )?;

        self.invalidate_deferred_peel_candidate_cache(&group_id);
        self.epoch_manager.commit_pending(prepared_pending);
        self.audit_group(
            &group_id,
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
        self.track_pending_origin_commit(pending_ref, commit_msg.id.clone());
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
            blocked: None,
        });
        request.last_proposed_epoch = Some(proposed_epoch);
        self.record_sent_openmls_message_with_leave_request(
            &msg,
            proposal_bytes.as_slice(),
            &group_id,
            proposed_epoch,
            request,
        )?;

        Ok(SendResult::Proposal { msg })
    }

    /// Record an admin's leave before anything is published (mdk#3014). The
    /// leave re-drive then stages the step-down and, once that state is
    /// canonical, the SelfRemove (`next_leave_step`), so a step-down that is
    /// refused, possibly exposed or superseded is staged again rather than
    /// leaving the account demoted with no leave. `None` when this account
    /// is not an active admin: the caller sends an ordinary Leave.
    ///
    /// A send made while an intent queued earlier still waits for the drain
    /// is queued behind it instead, as a Leave is (mdk#2842). Recorded now,
    /// the request would hold the drain to the leave, and the removal would
    /// discard the earlier intent unsent. The drain records the request when
    /// it reaches the queued leave, even if the account has become the last
    /// active admin since: that leave had started, so the re-drive blocks it
    /// (`LeaveBlockReason::LastActiveAdmin`) rather than the drain refusing
    /// it after the app already showed it. The request replaces the queued
    /// leave in one storage transaction: a queued leave left beside its
    /// request would record the leave again after a Cancel cleared it.
    pub(crate) fn do_request_admin_leave(
        &mut self,
        group_id: &GroupId,
        entry: AdminLeaveEntry,
    ) -> Result<Option<SendResult>, EngineError> {
        if let Some(request) = self.load_leave_request_state(group_id)? {
            // The request already holds the leave the drain reached.
            if entry == AdminLeaveEntry::Prepare {
                for id in self.queued_admin_leave_ids(group_id)? {
                    self.storage.delete_queued_outbound_intent(&id)?;
                }
            }
            self.schedule_pending_convergence_group(group_id);
            return Ok(Some(SendResult::LeaveRequested { request }));
        }
        // A leave already queued answers a repeated call, whatever the admin
        // list now says.
        if entry == AdminLeaveEntry::Send
            && let Some(record) = self
                .storage
                .list_queued_outbound_intents(group_id)?
                .into_iter()
                .find(|record| matches!(record.intent, SendIntent::StepDownAndLeave { .. }))
        {
            return Ok(Some(SendResult::Queued {
                group_id: group_id.clone(),
                intent_id: record.id,
            }));
        }
        let authority = self.capture_group_authority_facts(group_id)?;
        if !authority.is_admin {
            return Ok(None);
        }
        // member-departure.md, "Behavior": the last active admin cannot start
        // a leave; it designates another admin first.
        if entry == AdminLeaveEntry::Send && authority.admin_count < 2 {
            return Err(EngineError::AdminDepletion {
                group_id: group_id.clone(),
            });
        }
        if entry == AdminLeaveEntry::Send
            && self.has_queued_intent_awaiting_preparation(group_id)?
        {
            let queued = self.queue_outbound_intent(
                group_id.clone(),
                SendIntent::StepDownAndLeave {
                    group_id: group_id.clone(),
                },
                0,
            )?;
            OutboundQueueReason::EarlierIntentQueued.trace();
            return Ok(Some(queued));
        }
        let request = LeaveRequest {
            group_id: group_id.clone(),
            requested_at_ms: self.convergence_now_ms(),
            last_proposed_epoch: None,
            blocked: None,
        };
        match entry {
            AdminLeaveEntry::Send => self.put_leave_request_state(&request)?,
            AdminLeaveEntry::Prepare => {
                let queued = self.queued_admin_leave_ids(group_id)?;
                self.put_leave_request_state_replacing(&request, &queued)?;
            }
        }
        self.schedule_pending_convergence_group(group_id);
        tracing::info!(
            target: "cgka_engine::leave_request",
            method = "do_request_admin_leave",
            "admin leave request recorded"
        );
        Ok(Some(SendResult::LeaveRequested { request }))
    }

    /// The group's queued admin leaves: at most one, since a repeated
    /// `StepDownAndLeave` returns the queued row.
    fn queued_admin_leave_ids(&self, group_id: &GroupId) -> Result<Vec<MessageId>, EngineError> {
        Ok(self
            .storage
            .list_queued_outbound_intents(group_id)?
            .into_iter()
            .filter(|record| matches!(record.intent, SendIntent::StepDownAndLeave { .. }))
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

        if let Some(state) = self.epoch_manager.state(group_id)
            && !matches!(state, EpochState::Stable { .. })
        {
            return Err(EngineError::InvalidTransition(
                cgka_traits::engine_state::InvalidTransition {
                    from: state.name(),
                    to: "Leave",
                    reason: "leave requires Stable",
                },
            ));
        }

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

        let signer = self.signer_for_ciphersuite(mls_group.ciphersuite())?;
        let proposal = mls_group
            .leave_group_via_self_remove(&provider, &signer)
            .map_err(|e| EngineError::Backend(format!("self_remove: {e:?}")))?;

        let bytes = proposal
            .tls_serialize_detached()
            .map_err(|e| EngineError::Serialize(format!("{e:?}")))?;

        let ctx = crate::group_lifecycle::build_group_context_snapshot(&mls_group, &provider)?;
        let wrapped = self
            .peeler
            .wrap_group_message(
                &EncryptedPayload {
                    ciphertext: bytes.clone(),
                    aad: vec![],
                },
                &ctx,
            )
            .map_err(EngineError::Peeler)?;
        let wrapped = route_wrapped_group_message(wrapped, &ctx);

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
            LeaveStep::StepDown => {
                self.stage_leave_step_down(group_id)?;
                return Ok(LeaveRedrive::SteppedDown);
            }
            LeaveStep::SelfRemove => {}
        }

        let (msg, proposal_bytes, proposed_epoch) = self.prepare_self_remove_proposal(group_id)?;
        request.last_proposed_epoch = Some(proposed_epoch);
        self.record_sent_openmls_message_with_leave_request(
            &msg,
            proposal_bytes.as_slice(),
            group_id,
            proposed_epoch,
            &request,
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
        if let Some(state) = self.epoch_manager.state(&group_id)
            && !matches!(state, EpochState::Stable { .. })
        {
            return Err(EngineError::InvalidTransition(
                cgka_traits::engine_state::InvalidTransition {
                    from: state.name(),
                    to: "send",
                    reason: "send requires Stable",
                },
            ));
        }

        let provider = EngineOpenMlsProvider::<S>::new(&self.crypto, self.storage.mls_storage());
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
            return Err(EngineError::InvalidTransition(
                cgka_traits::engine_state::InvalidTransition {
                    from: "RestoredEpoch",
                    to: "send",
                    reason: "restored epoch requires a confirmed self update",
                },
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
        // one transaction turns that write's two autocommits into one COMMIT
        // (one fsync under `synchronous = FULL`).
        let signer = self.signer_for_ciphersuite(mls_group.ciphersuite())?;
        let out_bytes = self.storage.with_transaction(|_storage| {
            let out: MlsMessageOut = mls_group
                .create_message(&provider, &signer, &payload)
                .map_err(|e| EngineError::Backend(format!("create_message: {e:?}")))?;
            out.tls_serialize_detached()
                .map_err(|e| EngineError::Serialize(format!("{e:?}")))
        })?;

        let ctx = group_lifecycle::build_group_context_snapshot(&mls_group, &provider)?;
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
        if let Some(offer_record) = answered_offer {
            self.record_sent_openmls_application_message_with_reinit_offer(
                &wrapped,
                out_bytes.as_slice(),
                &group_id,
                source_epoch,
                own_application_stamp,
                offer_record,
            )?;
        } else {
            self.record_sent_openmls_application_message(
                &wrapped,
                out_bytes.as_slice(),
                &group_id,
                source_epoch,
                own_application_stamp,
            )?;
        }
        self.return_mls_group(&group_id, mls_group);

        Ok(SendResult::ApplicationMessage {
            msg: wrapped,
            group_id,
            app_event_id: app_event.id,
            source_epoch,
            retention,
            authority,
        })
    }
}

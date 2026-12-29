//! Trusted device-group sibling chat healing (`kind 479`, `mdk#5252`):
//! runtime forwards to the engine's sibling-recovery methods, Policy A
//! out-of-band Blossom ratchet-tree upload for `RecoverMembers` commits, and
//! startup/maintenance retirement of expired stored sibling-recovery offers.

use cgka_traits::app_components::{DeviceRosterV1, DeviceSlotId};
use cgka_traits::ratchet_tree_reference::OutboundRatchetTreeMode;
use cgka_traits::transport::Timestamp;
use cgka_traits::{EngineError, EpochId, GroupId, KeyPackage, MessageId, TransportAdapter};

use super::{AccountDeviceEffects, AccountDeviceRuntime, AccountError, AccountResult, PublishWork};
use crate::key_package::KeyPackagePublisher;
use crate::routing::TransportRoutingPolicy;
use crate::session::{
    ExpectedSiblingRecoveryGrant, OwedSiblingWelcome, RatchetTreeFetchInspection,
    SessionSiblingRecoveryStageOutcome, SiblingRecoveryGrant, SiblingRecoveryIneligibleReason,
    SiblingRecoveryJoinOutcome, SiblingRecoveryMessage, SiblingRecoveryProbe,
    SiblingRecoveryProbeEvaluation,
};

/// Outcome of staging and publishing a coordinator-side `kind 479` sibling
/// recovery `Grant` commit under Policy A ratchet-tree delivery.
#[derive(Debug)]
pub enum SiblingRecoveryPublishOutcome {
    /// Atomic `RecoverMembers` commit staged and handed off to transport.
    Published {
        commit_id: MessageId,
        effects: Box<AccountDeviceEffects>,
    },
    /// Requester's probed state already matches this coordinator's settled tip;
    /// zero Commit and zero Welcome emitted.
    AlreadyConverged,
    /// Coordinator is no longer eligible to serve this grant.
    Ineligible(SiblingRecoveryIneligibleReason),
}

impl<A, R, K> AccountDeviceRuntime<A, R, K>
where
    A: TransportAdapter,
    R: TransportRoutingPolicy,
    K: KeyPackagePublisher,
{
    /// Evaluate a `kind 479` sibling recovery `Probe` against settled MLS
    /// state. See [`cgka_engine::Engine::evaluate_sibling_recovery_probe`].
    pub fn evaluate_sibling_recovery_probe(
        &self,
        group_id: &GroupId,
        roster: &DeviceRosterV1,
        requester_slot: DeviceSlotId,
        probe: &SiblingRecoveryProbe,
    ) -> AccountResult<SiblingRecoveryProbeEvaluation> {
        Ok(self
            .session
            .evaluate_sibling_recovery_probe(group_id, roster, requester_slot, probe)?)
    }

    /// Coordinator-side staging + Policy A (64 KiB + device-group NIP-11)
    /// Blossom ratchet-tree upload + publication of an atomic `RecoverMembers`
    /// commit for a validated `kind 479` sibling recovery `Grant`.
    #[expect(
        clippy::too_many_arguments,
        reason = "coordinator grant publication binds group, roster, requester slot, probed anchor, grant, and device group for Policy A limits"
    )]
    pub async fn stage_and_publish_sibling_recovery_grant(
        &mut self,
        group_id: &GroupId,
        roster: &DeviceRosterV1,
        requester_slot: DeviceSlotId,
        probe_epoch: EpochId,
        probe_authenticator_hash: [u8; 32],
        grant: &SiblingRecoveryGrant,
        device_group_id: Option<&GroupId>,
    ) -> AccountResult<SiblingRecoveryPublishOutcome> {
        let initial = self
            .session
            .stage_sibling_recovery_grant(
                group_id,
                roster,
                requester_slot,
                probe_epoch,
                probe_authenticator_hash,
                grant,
                OutboundRatchetTreeMode::Inline,
            )
            .await?;
        let mut effects = match initial {
            SessionSiblingRecoveryStageOutcome::AlreadyConverged => {
                return Ok(SiblingRecoveryPublishOutcome::AlreadyConverged);
            }
            SessionSiblingRecoveryStageOutcome::Ineligible(reason) => {
                return Ok(SiblingRecoveryPublishOutcome::Ineligible(reason));
            }
            SessionSiblingRecoveryStageOutcome::Staged(effects) => *effects,
        };

        let Some((mut commit_id, pending)) = effects.publish.iter().find_map(|work| match work {
            PublishWork::GroupEvolution { msg, pending, .. } => Some((msg.id.clone(), *pending)),
            _ => None,
        }) else {
            return Err(EngineError::Backend(
                "sibling recovery staging did not produce a group evolution".into(),
            )
            .into());
        };

        // Policy A: switch to Blossom external ratchet-tree delivery whenever
        // the inline RecoveryWelcome exceeds the 64 KiB threshold or the device
        // group's known relay limits, the requester's KP supports `0xF2E1`, and
        // an upload endpoint is configured.
        let endpoints = self.ratchet_tree_upload_endpoints(Some(group_id));
        let supports_ref = self
            .session
            .private_key_package_supports_ratchet_tree_reference(&grant.key_package)
            .unwrap_or(false);
        if !endpoints.is_empty()
            && supports_ref
            && let Some(json_bytes) = self
                .session
                .staged_sibling_recovery_welcome_bytes(group_id, &commit_id)?
        {
            // `json_bytes` already carries base64-encoded `SiblingWelcome`;
            // convert to raw-equivalent length for `evaluate_sibling_welcome_delivery`.
            let raw_equiv = json_bytes.saturating_mul(3) / 4;
            let (needs_external_tree, inline_explicitly_admitted) = self
                .evaluate_sibling_welcome_delivery(device_group_id, raw_equiv)
                .await;
            if needs_external_tree {
                // Roll back the unexposed inline staging before staging the
                // external-reference commit so no stale Pending row remains.
                let rollback = self.session.publish_failed(pending).await?;
                let _ = self.publish_session_effects(rollback).await?;

                let ext_staged = self
                    .session
                    .stage_sibling_recovery_grant(
                        group_id,
                        roster,
                        requester_slot,
                        probe_epoch,
                        probe_authenticator_hash,
                        grant,
                        OutboundRatchetTreeMode::ExternalReference,
                    )
                    .await?;
                let ext_effects = match ext_staged {
                    SessionSiblingRecoveryStageOutcome::AlreadyConverged => {
                        return Ok(SiblingRecoveryPublishOutcome::AlreadyConverged);
                    }
                    SessionSiblingRecoveryStageOutcome::Ineligible(reason) => {
                        return Ok(SiblingRecoveryPublishOutcome::Ineligible(reason));
                    }
                    SessionSiblingRecoveryStageOutcome::Staged(ext_effects) => *ext_effects,
                };
                let Some((ext_commit_id, ext_pending)) =
                    ext_effects.publish.iter().find_map(|work| match work {
                        PublishWork::GroupEvolution { msg, pending, .. } => {
                            Some((msg.id.clone(), *pending))
                        }
                        _ => None,
                    })
                else {
                    return Err(EngineError::Backend(
                        "external sibling recovery staging did not produce a group evolution"
                            .into(),
                    )
                    .into());
                };
                self.note_sealing_commit(ext_pending);
                let blob = self
                    .ratchet_tree_custody()
                    .outbound_blob_for_commit(group_id, &ext_commit_id)?
                    .ok_or_else(|| {
                        EngineError::Backend(
                            "staged external sibling recovery missing outbound ratchet_tree blob"
                                .into(),
                        )
                    })?;
                match self
                    .upload_ratchet_tree_blob_to_endpoints(&endpoints, &blob)
                    .await
                {
                    Ok(locators) => {
                        if let Err(error) = self
                            .ratchet_tree_custody()
                            .attach_locators(&blob.blob_sha256, &locators)
                        {
                            self.forget_sealing_commit(ext_pending);
                            let rb = self.session.publish_failed(ext_pending).await?;
                            let _ = self.publish_session_effects(rb).await;
                            self.note_ratchet_tree_custody_changed();
                            return Err(error.into());
                        }
                        self.forget_sealing_commit(ext_pending);
                        self.note_ratchet_tree_custody_changed();
                        commit_id = ext_commit_id;
                        effects = ext_effects;
                    }
                    Err(AccountError::RatchetTreeBlobUploadFailed) => {
                        self.forget_sealing_commit(ext_pending);
                        let rb = self.session.publish_failed(ext_pending).await?;
                        let _ = self.publish_session_effects(rb).await;
                        self.note_ratchet_tree_custody_changed();
                        if !inline_explicitly_admitted {
                            return Err(AccountError::RatchetTreeBlobUploadFailed);
                        }
                        // Fallback to inline only when device-group relays
                        // explicitly admit the inline payload size.
                        let fallback = self
                            .session
                            .stage_sibling_recovery_grant(
                                group_id,
                                roster,
                                requester_slot,
                                probe_epoch,
                                probe_authenticator_hash,
                                grant,
                                OutboundRatchetTreeMode::Inline,
                            )
                            .await?;
                        match fallback {
                            SessionSiblingRecoveryStageOutcome::AlreadyConverged => {
                                return Ok(SiblingRecoveryPublishOutcome::AlreadyConverged);
                            }
                            SessionSiblingRecoveryStageOutcome::Ineligible(reason) => {
                                return Ok(SiblingRecoveryPublishOutcome::Ineligible(reason));
                            }
                            SessionSiblingRecoveryStageOutcome::Staged(inline_effects) => {
                                commit_id = inline_effects
                                    .publish
                                    .iter()
                                    .find_map(|work| match work {
                                        PublishWork::GroupEvolution { msg, .. } => {
                                            Some(msg.id.clone())
                                        }
                                        _ => None,
                                    })
                                    .ok_or_else(|| {
                                        EngineError::Backend(
                                            "inline fallback sibling recovery missing evolution"
                                                .into(),
                                        )
                                    })?;
                                effects = *inline_effects;
                            }
                        }
                    }
                    Err(error) => {
                        self.forget_sealing_commit(ext_pending);
                        let rb = self.session.publish_failed(ext_pending).await?;
                        let _ = self.publish_session_effects(rb).await;
                        self.note_ratchet_tree_custody_changed();
                        return Err(error);
                    }
                }
            }
        }

        let published_effects = self.publish_session_effects(effects).await?;
        Ok(SiblingRecoveryPublishOutcome::Published {
            commit_id,
            effects: Box::new(published_effects),
        })
    }

    /// Confirmed `kind 479` sibling recovery Welcomes owed for delivery over
    /// the trusted device group at `now`.
    pub fn owed_sibling_recovery_welcomes(
        &self,
        now: Timestamp,
    ) -> AccountResult<Vec<OwedSiblingWelcome>> {
        Ok(self.session.owed_sibling_recovery_welcomes(now)?)
    }

    /// Carried `kind 479` sibling recovery Welcome rows matching any of `carriers`.
    pub fn carried_sibling_recovery_welcomes_for_carriers(
        &self,
        carriers: &[&[u8]],
    ) -> AccountResult<Vec<(MessageId, Vec<u8>)>> {
        Ok(self
            .session
            .carried_sibling_recovery_welcomes_for_carriers(carriers)?)
    }

    /// Record `carrier` (device-group app event id bytes) before publishing a
    /// `kind 479` `RecoveryWelcome`.
    pub fn carry_sibling_recovery_welcome(
        &self,
        id: &MessageId,
        carrier: &[u8],
    ) -> AccountResult<bool> {
        Ok(self.session.carry_sibling_recovery_welcome(id, carrier)?)
    }

    /// Mark an owed `kind 479` `RecoveryWelcome` delivered once `carrier`
    /// published cleanly.
    pub fn sibling_recovery_welcome_delivered(
        &self,
        id: &MessageId,
        carrier: &[u8],
    ) -> AccountResult<bool> {
        Ok(self
            .session
            .sibling_recovery_welcome_delivered(id, carrier)?)
    }

    /// Clear `carrier` on `id` if that `kind 479` publish failed without
    /// reaching any relay (keeping the association while a frozen fanout is
    /// still in flight).
    pub fn sibling_recovery_welcome_send_failed(
        &self,
        id: &MessageId,
        carrier: &[u8],
    ) -> AccountResult<bool> {
        if self.session.sibling_welcome_carrier_in_flight(carrier)? {
            return Ok(false);
        }
        Ok(self
            .session
            .sibling_recovery_welcome_send_failed(id, carrier)?)
    }

    /// Build a requester-side `kind 479` `Probe` plus its `local_state_token`.
    pub fn build_sibling_recovery_probe(
        &self,
        group_id: &GroupId,
        request_id: [u8; 32],
        expires_at: u64,
        recent_own_message_ids: Vec<[u8; 32]>,
        recent_own_message_ids_truncated: bool,
    ) -> AccountResult<(SiblingRecoveryMessage, [u8; 32])> {
        Ok(self.session.build_sibling_recovery_probe(
            group_id,
            request_id,
            expires_at,
            recent_own_message_ids,
            recent_own_message_ids_truncated,
        )?)
    }

    /// Issue one fresh single-use private KeyPackage reserved exclusively for
    /// `kind 479` sibling recovery targeting `(group_id, coordinator_slot)`.
    pub fn issue_sibling_recovery_key_package(
        &mut self,
        group_id: &GroupId,
        coordinator_slot: &DeviceSlotId,
    ) -> AccountResult<(KeyPackage, Vec<u8>)> {
        Ok(self
            .session
            .issue_sibling_recovery_key_package(group_id, coordinator_slot)?)
    }

    /// Release an abandoned, refused, or timed-out `kind 479` recovery KP.
    pub fn abandon_sibling_recovery_key_package(
        &mut self,
        group_id: &GroupId,
        key_package_ref: &[u8],
    ) -> AccountResult<bool> {
        Ok(self
            .session
            .abandon_sibling_recovery_key_package(group_id, key_package_ref)?)
    }

    /// Sign a `kind 479` sibling recovery `Grant` for a usable or
    /// `Unrecoverable` copy.
    #[expect(
        clippy::too_many_arguments,
        reason = "grant signing binds group, coordinator slot, request nonce, expiry, local branch token, coordinator source, and private KP"
    )]
    pub fn sign_sibling_recovery_grant(
        &self,
        group_id: &GroupId,
        coordinator_slot: DeviceSlotId,
        request_id: [u8; 32],
        expires_at: u64,
        expected_local_state_token: &[u8; 32],
        source: &cgka_traits::group_recovery::GroupRecoverySource,
        key_package: &KeyPackage,
    ) -> AccountResult<SiblingRecoveryMessage> {
        Ok(self.session.sign_sibling_recovery_grant(
            group_id,
            coordinator_slot,
            request_id,
            expires_at,
            expected_local_state_token,
            source,
            key_package,
        )?)
    }

    /// Non-consuming pre-fetch R9 ratchet-tree inspection for a `kind 479`
    /// `RecoveryWelcome` carrying a `SiblingWelcomeV4` external tree reference.
    pub fn inspect_sibling_recovery_welcome_for_ratchet_tree_fetch(
        &self,
        message_id: &MessageId,
        welcome_envelope: &SiblingRecoveryMessage,
        expected_grant: &ExpectedSiblingRecoveryGrant,
        created_at: Option<Timestamp>,
    ) -> AccountResult<RatchetTreeFetchInspection> {
        Ok(self
            .session
            .inspect_sibling_recovery_welcome_for_ratchet_tree_fetch(
                message_id,
                welcome_envelope,
                expected_grant,
                created_at,
            )?)
    }

    /// Admit a `kind 479` `RecoveryWelcome` against an active durable grant,
    /// applying hybrid auto-install vs `AwaitingConfirmation`.
    pub async fn join_sibling_recovery_welcome(
        &mut self,
        message_id: &MessageId,
        welcome_envelope: &SiblingRecoveryMessage,
        expected_grant: &ExpectedSiblingRecoveryGrant,
        ratchet_tree: Option<&[u8]>,
        created_at: Option<Timestamp>,
    ) -> AccountResult<SiblingRecoveryJoinOutcome> {
        Ok(self
            .session
            .join_sibling_recovery_welcome(
                message_id,
                welcome_envelope,
                expected_grant,
                ratchet_tree,
                created_at,
            )
            .await?)
    }

    /// Retire expired or branch-stale stored `kind 479` sibling recovery rejoin
    /// offers (and release their reserved recovery KeyPackages). Called at
    /// restart/rehydration and maintenance so downtime expiry never leaves a
    /// wedged offer behind (`SiblingRecovery.tla`).
    pub fn retire_expired_sibling_recovery_offers(&mut self) -> AccountResult<Vec<GroupId>> {
        Ok(self.session.retire_expired_sibling_recovery_offers()?)
    }

    /// Configure the set of `Unrecoverable` groups currently deferred from
    /// `#2672` NIP-59 (`kind 1159`) automatic rejoin while the Phase 1
    /// `KIND_SIBLING_RECOVERY` (`479`) fast-path runs first.
    pub fn set_sibling_recovery_deferred_groups(
        &mut self,
        groups: std::collections::HashSet<GroupId>,
    ) {
        self.sibling_recovery_deferred_groups = groups;
    }

    /// Whether `group_id` requires `marmot.group.account-devices.v1`.
    pub fn group_requires_account_devices(&self, group_id: &GroupId) -> AccountResult<bool> {
        Ok(self.session.group_requires_account_devices(group_id)?)
    }
}

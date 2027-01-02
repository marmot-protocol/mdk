//! Trusted device-group sibling chat healing (`kind 479`, `mdk#5252`):
//! runtime forwards to the engine's sibling-recovery methods, Policy A
//! out-of-band Blossom ratchet-tree upload for `RecoverMembers` commits, and
//! startup/maintenance retirement of expired stored sibling-recovery offers.

use cgka_traits::app_components::{DeviceRosterV1, DeviceSlotId};
use cgka_traits::ratchet_tree_reference::OutboundRatchetTreeMode;
use cgka_traits::storage::OutboundFanoutStorage as _;
use cgka_traits::transport::Timestamp;
use cgka_traits::{
    EngineError, FanoutMlsState, GroupId, KeyPackage, MessageId, MessageState, OutboundFanout,
    TransportAdapter,
};

use super::{AccountDeviceEffects, AccountDeviceRuntime, AccountError, AccountResult, PublishWork};
use crate::key_package::KeyPackagePublisher;
use crate::routing::TransportRoutingPolicy;
use crate::session::{
    ActiveSiblingRecoveryGrant, ExpectedSiblingRecoveryGrant, MAX_SIBLING_RECOVERY_BODY_BYTES,
    OwedSiblingWelcome, RatchetTreeFetchInspection, SessionEffects, SessionError,
    SessionSiblingRecoveryStageOutcome, SiblingRecoveryGrant, SiblingRecoveryGrantOptions,
    SiblingRecoveryIneligibleReason, SiblingRecoveryJoinOutcome, SiblingRecoveryMessage,
    SiblingRecoveryProbe, SiblingRecoveryProbeEvaluation, SiblingRecoveryProbeTip,
    SiblingWelcomeResendOutcome,
};

/// Current lifecycle status of a coordinator-staged `kind 479` `RecoverMembers`
/// commit, distinguishing temporary branch deferral within `max_rewind_commits`
/// from terminal invalidation (`marmot#574`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SiblingRecoveryCommitStatus {
    /// Commit is still awaiting relay confirmation.
    Pending,
    /// Commit confirmed (`Processed` / `FanoutMlsState::Confirmed`) on the
    /// currently selected branch.
    Confirmed,
    /// Commit rolled back or failed with zero relays accepting it; safe to
    /// restore coordinator cooldown.
    RolledBackUnexposed,
    /// Commit lost branch selection while remaining deferred (still eligible
    /// within `max_rewind_commits`): suspend releasing/resending
    /// `recovery_welcome`, retain the prepared Welcome & any uploaded blob
    /// across restarts, and do NOT waive coordinator cooldown.
    Deferred,
    /// Commit is terminally invalidated (passed `max_rewind_commits` or failed
    /// after relay exposure): permanently stop resending, delete any uploaded
    /// ratchet-tree blob, and waive coordinator cooldown for this attempt.
    TerminallyInvalidated,
}

/// Outcome of staging and publishing a coordinator-side `kind 479` sibling
/// recovery `Grant` commit under Policy A ratchet-tree delivery.
#[derive(Debug)]
pub enum SiblingRecoveryPublishOutcome {
    /// Atomic `RecoverMembers` commit staged and handed off to transport.
    Published {
        commit_id: MessageId,
        effects: Box<AccountDeviceEffects>,
    },
    /// Commit was rolled back synchronously before any relay accepted it;
    /// caller should restore cooldown and avoid tracking a pending commit.
    RolledBackUnexposed { effects: Box<AccountDeviceEffects> },
    /// `publish_session_effects` or post-publish status inspection returned an
    /// error after the commit may have reached a relay; caller MUST preserve
    /// cooldown, retain `commit_id`, keep `delta_history_queued = false`, and
    /// project any already-drained `effects` returned by a successful publish.
    UncertainPostPublish {
        commit_id: MessageId,
        effects: Option<Box<AccountDeviceEffects>>,
    },
    /// Requester's probed state already matches this coordinator's settled tip;
    /// zero Commit and zero Welcome emitted.
    AlreadyConverged,
    /// A usable-copy offer reported `corroborated_by_other_account == true`,
    /// but the actual Commit parent no longer qualifies; refused cleanly
    /// without staging or publishing any Commit.
    CorroborationLost,
    /// The prepared `recovery_welcome` exceeds the device group's delivery
    /// limit and external `0xf2e1` ratchet-tree delivery is unavailable;
    /// Commit was abandoned BEFORE publication so the requester's old leaf
    /// remains intact.
    Undeliverable,
    /// Coordinator is no longer eligible to serve this grant.
    Ineligible(SiblingRecoveryIneligibleReason),
}

enum StagedExternalOutcome {
    Ready {
        commit_id: MessageId,
        effects: SessionEffects,
    },
    AlreadyConverged,
    CorroborationLost,
    Undeliverable,
    Ineligible(SiblingRecoveryIneligibleReason),
}

#[derive(Clone, Copy)]
struct SiblingRecoveryStageTarget<'a> {
    group_id: &'a GroupId,
    roster: &'a DeviceRosterV1,
    requester_slot: DeviceSlotId,
    probe_tip: Option<SiblingRecoveryProbeTip>,
    offer_corroborated: bool,
    grant: &'a SiblingRecoveryGrant,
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

    async fn stage_sibling_recovery_grant(
        &mut self,
        target: SiblingRecoveryStageTarget<'_>,
        mode: OutboundRatchetTreeMode,
    ) -> Result<SessionSiblingRecoveryStageOutcome, SessionError> {
        self.session
            .stage_sibling_recovery_grant(
                target.group_id,
                target.roster,
                target.requester_slot,
                target.probe_tip,
                target.offer_corroborated,
                target.grant,
                mode,
            )
            .await
    }

    async fn stage_external_sibling_recovery_grant(
        &mut self,
        target: SiblingRecoveryStageTarget<'_>,
        device_group_id: Option<&GroupId>,
        endpoints: &[String],
        allow_inline_fallback: bool,
    ) -> AccountResult<StagedExternalOutcome> {
        let ext_staged = self
            .stage_sibling_recovery_grant(target, OutboundRatchetTreeMode::ExternalReference)
            .await?;
        let ext_effects = match ext_staged {
            SessionSiblingRecoveryStageOutcome::AlreadyConverged => {
                return Ok(StagedExternalOutcome::AlreadyConverged);
            }
            SessionSiblingRecoveryStageOutcome::CorroborationLost => {
                return Ok(StagedExternalOutcome::CorroborationLost);
            }
            SessionSiblingRecoveryStageOutcome::Ineligible(reason) => {
                return Ok(StagedExternalOutcome::Ineligible(reason));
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
                "external sibling recovery staging did not produce a group evolution".into(),
            )
            .into());
        };
        self.note_sealing_commit(ext_pending);
        let blob = self
            .ratchet_tree_custody()
            .outbound_blob_for_commit(target.group_id, &ext_commit_id)?
            .ok_or_else(|| {
                EngineError::Backend(
                    "staged external sibling recovery missing outbound ratchet_tree blob".into(),
                )
            })?;
        match self
            .upload_ratchet_tree_blob_to_endpoints(endpoints, &blob)
            .await
        {
            Ok(locators) => {
                if let Err(error) = self
                    .ratchet_tree_custody()
                    .attach_locators(&blob.blob_sha256, &locators)
                {
                    let rb = self.rollback_sealing_commit(ext_pending).await?;
                    let _ = self.publish_session_effects(rb).await;
                    self.note_ratchet_tree_custody_changed();
                    return Err(error.into());
                }
                // `marmot#574` pre-publish deliverability: validate the final
                // external `recovery_welcome` envelope (including its attached
                // `ratchet_tree` locators) against device-group relay limits
                // and the 256 KiB body cap BEFORE publishing the Commit. If it
                // still cannot fit, roll back (condemning the uploaded blob) so
                // the requester's old leaf remains intact.
                let staged_json_bytes = match self.session.staged_sibling_recovery_welcome_bytes(
                    target.group_id,
                    &ext_commit_id,
                    self.wall_clock.now(),
                ) {
                    Ok(bytes) => bytes,
                    Err(error) => {
                        let rb = self.rollback_sealing_commit(ext_pending).await?;
                        let _ = self.publish_session_effects(rb).await;
                        self.note_ratchet_tree_custody_changed();
                        return Err(error.into());
                    }
                };
                if let Some(json_bytes) = staged_json_bytes {
                    if device_group_id.is_some_and(|dg_id| {
                        !self.has_admitted_device_group_publish_endpoints(dg_id)
                    }) {
                        let rb = self.rollback_sealing_commit(ext_pending).await?;
                        let _ = self.publish_session_effects(rb).await;
                        self.note_ratchet_tree_custody_changed();
                        return Ok(StagedExternalOutcome::Undeliverable);
                    }
                    let raw_equiv = json_bytes.saturating_mul(3) / 4;
                    let (_, relay_oversized, _) = self
                        .evaluate_sibling_welcome_delivery_details(device_group_id, raw_equiv)
                        .await;
                    if relay_oversized || json_bytes > MAX_SIBLING_RECOVERY_BODY_BYTES {
                        let rb = self.rollback_sealing_commit(ext_pending).await?;
                        let _ = self.publish_session_effects(rb).await;
                        self.note_ratchet_tree_custody_changed();
                        return Ok(StagedExternalOutcome::Undeliverable);
                    }
                }
                self.note_ratchet_tree_custody_changed();
                Ok(StagedExternalOutcome::Ready {
                    commit_id: ext_commit_id,
                    effects: ext_effects,
                })
            }
            Err(AccountError::RatchetTreeBlobUploadFailed) => {
                let rb = self.rollback_sealing_commit(ext_pending).await?;
                let _ = self.publish_session_effects(rb).await;
                self.note_ratchet_tree_custody_changed();
                if !allow_inline_fallback {
                    return Err(AccountError::RatchetTreeBlobUploadFailed);
                }
                let fallback = self
                    .stage_sibling_recovery_grant(target, OutboundRatchetTreeMode::Inline)
                    .await?;
                match fallback {
                    SessionSiblingRecoveryStageOutcome::AlreadyConverged => {
                        Ok(StagedExternalOutcome::AlreadyConverged)
                    }
                    SessionSiblingRecoveryStageOutcome::CorroborationLost => {
                        Ok(StagedExternalOutcome::CorroborationLost)
                    }
                    SessionSiblingRecoveryStageOutcome::Ineligible(reason) => {
                        Ok(StagedExternalOutcome::Ineligible(reason))
                    }
                    SessionSiblingRecoveryStageOutcome::Staged(inline_effects) => {
                        let (commit_id, inline_pending) = inline_effects
                            .publish
                            .iter()
                            .find_map(|work| match work {
                                PublishWork::GroupEvolution { msg, pending, .. } => {
                                    Some((msg.id.clone(), *pending))
                                }
                                _ => None,
                            })
                            .ok_or_else(|| {
                                EngineError::Backend(
                                    "inline fallback sibling recovery missing evolution".into(),
                                )
                            })?;
                        self.note_sealing_commit(inline_pending);
                        let fallback_json_bytes =
                            match self.session.staged_sibling_recovery_welcome_bytes(
                                target.group_id,
                                &commit_id,
                                self.wall_clock.now(),
                            ) {
                                Ok(bytes) => bytes,
                                Err(error) => {
                                    let rb = self.rollback_sealing_commit(inline_pending).await?;
                                    let _ = self.publish_session_effects(rb).await;
                                    return Err(error.into());
                                }
                            };
                        if let Some(json_bytes) = fallback_json_bytes {
                            if device_group_id.is_some_and(|dg_id| {
                                !self.has_admitted_device_group_publish_endpoints(dg_id)
                            }) {
                                let rb = self.rollback_sealing_commit(inline_pending).await?;
                                let _ = self.publish_session_effects(rb).await;
                                return Ok(StagedExternalOutcome::Undeliverable);
                            }
                            let raw_equiv = json_bytes.saturating_mul(3) / 4;
                            let (_, relay_oversized, _) = self
                                .evaluate_sibling_welcome_delivery_details(
                                    device_group_id,
                                    raw_equiv,
                                )
                                .await;
                            if relay_oversized || json_bytes > MAX_SIBLING_RECOVERY_BODY_BYTES {
                                let rb = self.rollback_sealing_commit(inline_pending).await?;
                                let _ = self.publish_session_effects(rb).await;
                                return Ok(StagedExternalOutcome::Undeliverable);
                            }
                        }
                        Ok(StagedExternalOutcome::Ready {
                            commit_id,
                            effects: *inline_effects,
                        })
                    }
                }
            }
            Err(error) => {
                let rb = self.rollback_sealing_commit(ext_pending).await?;
                let _ = self.publish_session_effects(rb).await;
                self.note_ratchet_tree_custody_changed();
                Err(error)
            }
        }
    }

    /// Coordinator-side staging + Policy A (64 KiB + device-group NIP-11 +
    /// 256 KiB `kind 479` envelope cap) Blossom ratchet-tree upload +
    /// publication of an atomic `RecoverMembers` commit for a validated
    /// `kind 479` sibling recovery `Grant`.
    #[expect(
        clippy::too_many_arguments,
        reason = "coordinator grant publication binds group, roster, requester slot, probed tip, offer corroboration, grant, and device group for Policy A limits"
    )]
    pub async fn stage_and_publish_sibling_recovery_grant(
        &mut self,
        group_id: &GroupId,
        roster: &DeviceRosterV1,
        requester_slot: DeviceSlotId,
        probe_tip: Option<SiblingRecoveryProbeTip>,
        offer_corroborated: bool,
        grant: &SiblingRecoveryGrant,
        device_group_id: Option<&GroupId>,
    ) -> AccountResult<SiblingRecoveryPublishOutcome> {
        let target = SiblingRecoveryStageTarget {
            group_id,
            roster,
            requester_slot,
            probe_tip,
            offer_corroborated,
            grant,
        };
        // Pre-publish deliverability (`marmot#574`): fail closed when the
        // device group has no adapter-admitted publish endpoints (e.g., all
        // route endpoints are excluded by relay safety or unavailable) BEFORE
        // staging or publishing any replacement Commit.
        if device_group_id
            .is_some_and(|dg_id| !self.has_admitted_device_group_publish_endpoints(dg_id))
        {
            return Ok(SiblingRecoveryPublishOutcome::Undeliverable);
        }
        let endpoints = self.ratchet_tree_upload_endpoints(Some(group_id));
        let profile = self
            .session
            .group_record(group_id)
            .map(|group| group.protocol_profile)
            .unwrap_or(cgka_traits::group::ProtocolProfile::Current);
        let grant_kp = KeyPackage::new(grant.key_package.clone()).with_protocol_profile(profile);
        let supports_ref = self
            .session
            .private_key_package_supports_ratchet_tree_reference(&grant_kp)
            .unwrap_or(false);
        let external_endpoints = supports_ref
            .then_some(endpoints.as_slice())
            .filter(|endpoints| !endpoints.is_empty());

        // Pre-stage Policy A check: estimate inline welcome size from the
        // current ratchet tree before staging inline, so trees exceeding the
        // 64 KiB threshold, device-group relay limits, or the 256 KiB
        // `kind 479` JSON cap go directly to Blossom external delivery without
        // failing inline envelope encoding first.
        let staged = if let Some(endpoints) = external_endpoints
            && let Ok(estimate_raw) = self
                .session
                .estimate_inline_sibling_recovery_welcome_bytes(group_id)
        {
            let estimated_json = estimate_raw.saturating_mul(4) / 3 + 512;
            let exceeds_envelope_cap = estimated_json > MAX_SIBLING_RECOVERY_BODY_BYTES;
            let (needs_external_tree, inline_explicitly_admitted) = self
                .evaluate_sibling_welcome_delivery(device_group_id, estimate_raw)
                .await;
            if needs_external_tree || exceeds_envelope_cap {
                self.stage_external_sibling_recovery_grant(
                    target,
                    device_group_id,
                    endpoints,
                    inline_explicitly_admitted && !exceeds_envelope_cap,
                )
                .await?
            } else {
                self.stage_inline_or_upgrade_sibling_recovery_grant(
                    target,
                    device_group_id,
                    Some(endpoints),
                )
                .await?
            }
        } else {
            self.stage_inline_or_upgrade_sibling_recovery_grant(
                target,
                device_group_id,
                external_endpoints,
            )
            .await?
        };
        let (commit_id, effects) = match staged {
            StagedExternalOutcome::Ready { commit_id, effects } => (commit_id, effects),
            StagedExternalOutcome::AlreadyConverged => {
                return Ok(SiblingRecoveryPublishOutcome::AlreadyConverged);
            }
            StagedExternalOutcome::CorroborationLost => {
                return Ok(SiblingRecoveryPublishOutcome::CorroborationLost);
            }
            StagedExternalOutcome::Undeliverable => {
                return Ok(SiblingRecoveryPublishOutcome::Undeliverable);
            }
            StagedExternalOutcome::Ineligible(reason) => {
                return Ok(SiblingRecoveryPublishOutcome::Ineligible(reason));
            }
        };

        // `marmot#574`: if `Lifetime.not_after` (`deliver_until`) already
        // passed BEFORE first publication of this never-attempted Commit
        // (e.g., while uploading an external ratchet tree), abandon the Commit
        // and condemn any uploaded blob without publishing.
        if self.session.staged_sibling_recovery_welcome_expired(
            group_id,
            &commit_id,
            self.wall_clock.now(),
        )? && let Some(pending) = effects.publish.iter().find_map(|work| match work {
            PublishWork::GroupEvolution { pending, .. } => Some(*pending),
            _ => None,
        }) {
            let rb = self.rollback_sealing_commit(pending).await?;
            let rb_effects = self.publish_session_effects(rb).await?;
            self.note_ratchet_tree_custody_changed();
            return Ok(SiblingRecoveryPublishOutcome::RolledBackUnexposed {
                effects: Box::new(rb_effects),
            });
        }

        match self.publish_session_effects(effects).await {
            Ok(published_effects) => match self.sibling_recovery_commit_status(&commit_id) {
                Ok(SiblingRecoveryCommitStatus::RolledBackUnexposed) => {
                    Ok(SiblingRecoveryPublishOutcome::RolledBackUnexposed {
                        effects: Box::new(published_effects),
                    })
                }
                Ok(_) => Ok(SiblingRecoveryPublishOutcome::Published {
                    commit_id,
                    effects: Box::new(published_effects),
                }),
                Err(_) => Ok(SiblingRecoveryPublishOutcome::UncertainPostPublish {
                    commit_id,
                    effects: Some(Box::new(published_effects)),
                }),
            },
            Err(_) => {
                // Once `publish_session_effects` has been entered, only treat
                // the commit as unexposed when durable status proves zero
                // relay exposure (`RolledBackUnexposed`). Any other outcome
                // (including a status-read failure) preserves cooldown and
                // commit tracking so post-confirm reconciliation resolves it.
                if matches!(
                    self.sibling_recovery_commit_status(&commit_id),
                    Ok(SiblingRecoveryCommitStatus::RolledBackUnexposed)
                ) {
                    Ok(SiblingRecoveryPublishOutcome::RolledBackUnexposed {
                        effects: Box::new(AccountDeviceEffects::default()),
                    })
                } else {
                    Ok(SiblingRecoveryPublishOutcome::UncertainPostPublish {
                        commit_id,
                        effects: None,
                    })
                }
            }
        }
    }

    async fn stage_inline_or_upgrade_sibling_recovery_grant(
        &mut self,
        target: SiblingRecoveryStageTarget<'_>,
        device_group_id: Option<&GroupId>,
        external_endpoints: Option<&[String]>,
    ) -> AccountResult<StagedExternalOutcome> {
        let initial = self
            .stage_sibling_recovery_grant(target, OutboundRatchetTreeMode::Inline)
            .await;
        let initial = match initial {
            Ok(outcome) => outcome,
            Err(error) => {
                if matches!(
                    error,
                    SessionError::Engine(EngineError::Serialize(ref msg))
                        if msg.contains("exceeds byte limit")
                ) {
                    if let Some(endpoints) = external_endpoints {
                        return self
                            .stage_external_sibling_recovery_grant(
                                target,
                                device_group_id,
                                endpoints,
                                false,
                            )
                            .await;
                    }
                    // Oversized inline `recovery_welcome` and external tree
                    // unavailable: no Commit was staged or published.
                    return Ok(StagedExternalOutcome::Undeliverable);
                }
                return Err(error.into());
            }
        };
        let effects = match initial {
            SessionSiblingRecoveryStageOutcome::AlreadyConverged => {
                return Ok(StagedExternalOutcome::AlreadyConverged);
            }
            SessionSiblingRecoveryStageOutcome::CorroborationLost => {
                return Ok(StagedExternalOutcome::CorroborationLost);
            }
            SessionSiblingRecoveryStageOutcome::Ineligible(reason) => {
                return Ok(StagedExternalOutcome::Ineligible(reason));
            }
            SessionSiblingRecoveryStageOutcome::Staged(effects) => *effects,
        };
        let Some((commit_id, pending)) = effects.publish.iter().find_map(|work| match work {
            PublishWork::GroupEvolution { msg, pending, .. } => Some((msg.id.clone(), *pending)),
            _ => None,
        }) else {
            return Err(EngineError::Backend(
                "sibling recovery staging did not produce a group evolution".into(),
            )
            .into());
        };
        self.note_sealing_commit(pending);
        let inline_json_bytes = match self.session.staged_sibling_recovery_welcome_bytes(
            target.group_id,
            &commit_id,
            self.wall_clock.now(),
        ) {
            Ok(bytes) => bytes,
            Err(error) => {
                let rollback = self.rollback_sealing_commit(pending).await?;
                let _ = self.publish_session_effects(rollback).await;
                return Err(error.into());
            }
        };
        if let Some(json_bytes) = inline_json_bytes {
            if device_group_id
                .is_some_and(|dg_id| !self.has_admitted_device_group_publish_endpoints(dg_id))
            {
                let rollback = self.rollback_sealing_commit(pending).await?;
                let _ = self.publish_session_effects(rollback).await?;
                return Ok(StagedExternalOutcome::Undeliverable);
            }
            let raw_equiv = json_bytes.saturating_mul(3) / 4;
            let (needs_external_tree, relay_oversized, inline_explicitly_admitted) = self
                .evaluate_sibling_welcome_delivery_details(device_group_id, raw_equiv)
                .await;
            let exceeds_body_cap = json_bytes > MAX_SIBLING_RECOVERY_BODY_BYTES;
            if let Some(endpoints) = external_endpoints {
                if needs_external_tree || exceeds_body_cap {
                    let rollback = self.rollback_sealing_commit(pending).await?;
                    let _ = self.publish_session_effects(rollback).await?;
                    return self
                        .stage_external_sibling_recovery_grant(
                            target,
                            device_group_id,
                            endpoints,
                            inline_explicitly_admitted && !relay_oversized && !exceeds_body_cap,
                        )
                        .await;
                }
            } else if relay_oversized || exceeds_body_cap {
                // Pre-publish deliverability (`marmot#574`): inline
                // `recovery_welcome` exceeds the device group's delivery limit
                // and external `0xf2e1` tree delivery is unavailable ->
                // abandon the staged Commit BEFORE publishing so the
                // requester's old leaf remains intact.
                let rollback = self.rollback_sealing_commit(pending).await?;
                let _ = self.publish_session_effects(rollback).await?;
                return Ok(StagedExternalOutcome::Undeliverable);
            }
        }
        Ok(StagedExternalOutcome::Ready { commit_id, effects })
    }

    /// Inspect the current durable status of a coordinator-staged `kind 479`
    /// `RecoverMembers` commit so callers distinguish temporary deferral
    /// (`Deferred`, within `max_rewind_commits`) from terminal invalidation
    /// (`TerminallyInvalidated`, which waives coordinator cooldown).
    pub fn sibling_recovery_commit_status(
        &self,
        commit_id: &MessageId,
    ) -> AccountResult<SiblingRecoveryCommitStatus> {
        let fanout = self
            .session
            .storage
            .outbound_fanout(commit_id)
            .map_err(SessionError::from)?;
        let unexposed = || {
            fanout
                .as_ref()
                .is_none_or(|f| f.outcome().accepted_targets == 0)
        };
        // Check durable message state FIRST so a Commit that previously
        // confirmed (`FanoutMlsState::Confirmed`) and later lost branch
        // selection reports `Deferred` or `TerminallyInvalidated` rather than
        // a stale `Confirmed`.
        match self.session.stored_message_state(commit_id)? {
            Some(MessageState::ConvergenceDeferred) => {
                return Ok(SiblingRecoveryCommitStatus::Deferred);
            }
            Some(MessageState::EpochInvalidated) => {
                return Ok(SiblingRecoveryCommitStatus::TerminallyInvalidated);
            }
            Some(MessageState::Failed) => {
                return Ok(if unexposed() {
                    SiblingRecoveryCommitStatus::RolledBackUnexposed
                } else {
                    SiblingRecoveryCommitStatus::TerminallyInvalidated
                });
            }
            Some(MessageState::Processed) => {
                return Ok(SiblingRecoveryCommitStatus::Confirmed);
            }
            _ => {}
        }
        match fanout.as_ref().map(OutboundFanout::mls_state) {
            Some(FanoutMlsState::Pending(_)) => Ok(SiblingRecoveryCommitStatus::Pending),
            Some(FanoutMlsState::Confirmed) => Ok(SiblingRecoveryCommitStatus::Confirmed),
            Some(FanoutMlsState::RolledBack) => Ok(if unexposed() {
                SiblingRecoveryCommitStatus::RolledBackUnexposed
            } else {
                SiblingRecoveryCommitStatus::TerminallyInvalidated
            }),
            _ => {
                if self.commit_withdrawn(commit_id)? {
                    Ok(SiblingRecoveryCommitStatus::TerminallyInvalidated)
                } else if unexposed() {
                    Ok(SiblingRecoveryCommitStatus::RolledBackUnexposed)
                } else {
                    Ok(SiblingRecoveryCommitStatus::TerminallyInvalidated)
                }
            }
        }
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
        owed: &OwedSiblingWelcome,
        carrier: &[u8],
    ) -> AccountResult<bool> {
        Ok(self.session.carry_sibling_recovery_welcome(owed, carrier)?)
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

    /// Re-arm a previously delivered `kind 479` `recovery_welcome` for
    /// heartbeat-driven resend (matching `kind 461` D35 semantics).
    pub fn rearm_sibling_recovery_welcome(
        &self,
        id: &MessageId,
        carrier: &[u8],
        now: Timestamp,
        roster: &DeviceRosterV1,
    ) -> AccountResult<SiblingWelcomeResendOutcome> {
        Ok(self
            .session
            .rearm_sibling_recovery_welcome(id, carrier, now, roster)?)
    }

    /// Whether a retained `kind 479` `recovery_welcome` resend obligation has
    /// terminally ended at `now` (expired, terminally invalidated, or group
    /// terminal/discarded).
    pub fn sibling_recovery_welcome_resend_has_ended(
        &self,
        id: &MessageId,
        now: Timestamp,
    ) -> AccountResult<bool> {
        Ok(self
            .session
            .sibling_recovery_welcome_resend_has_ended(id, now)?)
    }

    /// Reserve a generated `kind 479` `recovery_welcome` carrier's timestamp
    /// and attach its engine association on the session connection before
    /// external publication (for heartbeat-driven resends `>= 600s` later).
    pub fn reserve_sibling_recovery_welcome_carrier(
        &self,
        owed: &OwedSiblingWelcome,
        device_group: &GroupId,
        target: &DeviceSlotId,
        carrier: &[u8],
        created_at: u64,
    ) -> AccountResult<bool> {
        Ok(self.session.reserve_sibling_recovery_welcome_carrier(
            owed,
            device_group,
            target,
            carrier,
            created_at,
        )?)
    }

    /// Build a requester-side `kind 479` `probe` plus its
    /// `(local_state_token, old_device_key_hash)`.
    pub fn build_sibling_recovery_probe(
        &self,
        group_id: &GroupId,
        request_id: [u8; 32],
        expires_at: u64,
    ) -> AccountResult<(SiblingRecoveryMessage, [u8; 32], [u8; 32])> {
        Ok(self
            .session
            .build_sibling_recovery_probe(group_id, request_id, expires_at)?)
    }

    /// Issue one fresh single-use private KeyPackage reserved exclusively for
    /// `kind 479` sibling recovery targeting `(group_id, coordinator_slot)`.
    pub fn issue_sibling_recovery_key_package(
        &mut self,
        group_id: &GroupId,
        coordinator_slot: &DeviceSlotId,
        retain_signer: bool,
    ) -> AccountResult<(KeyPackage, Vec<u8>)> {
        Ok(self.session.issue_sibling_recovery_key_package(
            group_id,
            coordinator_slot,
            retain_signer,
        )?)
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

    /// Sign a `kind 479` sibling recovery `grant` for a usable or
    /// `Unrecoverable` copy, durably recording the active grant and enforcing
    /// timeout supersession & retained public-pair rules (`marmot#574`).
    #[expect(
        clippy::too_many_arguments,
        reason = "grant signing binds group, coordinator slot/key hash, request nonce, expiry, local branch token, private KP, and grant options"
    )]
    pub fn sign_sibling_recovery_grant(
        &self,
        group_id: &GroupId,
        coordinator_slot: DeviceSlotId,
        coordinator_key_hash: [u8; 32],
        request_id: [u8; 32],
        expires_at: u64,
        expected_local_state_token: &[u8; 32],
        key_package: &KeyPackage,
        options: SiblingRecoveryGrantOptions,
    ) -> AccountResult<SiblingRecoveryMessage> {
        Ok(self.session.sign_sibling_recovery_grant(
            group_id,
            coordinator_slot,
            coordinator_key_hash,
            request_id,
            expires_at,
            expected_local_state_token,
            key_package,
            options,
        )?)
    }

    /// Return the durable active `kind 479` sibling recovery grant for
    /// `group_id`, if any.
    pub fn active_sibling_recovery_grant(
        &self,
        group_id: &GroupId,
    ) -> AccountResult<Option<ActiveSiblingRecoveryGrant>> {
        Ok(self.session.active_sibling_recovery_grant(group_id)?)
    }

    /// Cancel an active `kind 479` sibling recovery grant without discarding
    /// the chat copy or deleting private keys while `Lifetime.not_after` has
    /// not passed (`marmot#574`).
    pub fn cancel_sibling_recovery_grant(&mut self, group_id: &GroupId) -> AccountResult<bool> {
        Ok(self.session.cancel_sibling_recovery_grant(group_id)?)
    }

    /// Discard an active `kind 479` sibling recovery grant and its unused
    /// private keys, resolving post-grant `Disbanding`/`Leaving` gates per
    /// Outcome (1) vs Outcome (3).
    pub fn discard_sibling_recovery_grant(&mut self, group_id: &GroupId) -> AccountResult<bool> {
        Ok(self.session.discard_sibling_recovery_grant(group_id)?)
    }

    /// Mark the active `kind 479` sibling recovery grant's probe baseline
    /// broken (e.g., after a same-epoch local application send), forcing fresh
    /// explicit confirmation on Welcome arrival without deleting keys.
    pub fn invalidate_sibling_recovery_probe_baseline(
        &mut self,
        group_id: &GroupId,
    ) -> AccountResult<bool> {
        Ok(self
            .session
            .invalidate_sibling_recovery_probe_baseline(group_id)?)
    }

    /// Clear stale `matching_welcome_observed` on the active grant for
    /// `(group_id, request_id)` after a terminal external blob failure or
    /// withdrawn-carrier drop when no viable delivery remains.
    pub fn clear_sibling_recovery_matching_welcome_observed(
        &mut self,
        group_id: &GroupId,
        request_id: &[u8; 32],
    ) -> AccountResult<bool> {
        Ok(self
            .session
            .clear_sibling_recovery_matching_welcome_observed(group_id, request_id)?)
    }

    /// Whether a usable local copy of `group_id` has local assurance that no
    /// uncorroborated authored group mutations, owed invites, or non-reinvite
    /// own commit intents would be overwritten (`marmot#574` pre-grant check).
    pub fn sibling_recovery_usable_copy_is_clean(&self, group_id: &GroupId) -> AccountResult<bool> {
        Ok(self
            .session
            .sibling_recovery_usable_copy_is_clean(group_id)?)
    }

    /// Resume a durably recorded active `kind 479` sibling recovery grant for
    /// `(group_id, request_id)` across a crash between the engine's
    /// active-grant transaction and the app's `Probing -> Granted` episode
    /// write.
    pub fn resume_sibling_recovery_grant(
        &self,
        group_id: &GroupId,
        request_id: &[u8; 32],
    ) -> AccountResult<Option<(SiblingRecoveryMessage, ActiveSiblingRecoveryGrant)>> {
        Ok(self
            .session
            .resume_sibling_recovery_grant(group_id, request_id)?)
    }

    /// Discard a withdrawn unconsumed held `kind 479` `recovery_welcome`
    /// carrier without mutating chat state or discarding `active_grant` or its
    /// private KeyPackage (`marmot#574`).
    pub fn discard_withdrawn_sibling_recovery_welcome_carrier(
        &mut self,
        carrier_message_id: &MessageId,
    ) -> AccountResult<bool> {
        Ok(self
            .session
            .discard_withdrawn_sibling_recovery_welcome_carrier(carrier_message_id)?)
    }

    /// Pre-fetch R9 ratchet-tree inspection for a `kind 479` `recovery_welcome`
    /// carrying an external `ratchet_tree` reference. Does not consume the
    /// KeyPackage on `Ready` or `Hold`, while a `GateDecision::RefuseAndDiscard`
    /// refusal discards the active grant, deletes its unused private
    /// KeyPackage, and resolves any covered `Disbanding`/`Leaving` gate.
    pub fn inspect_sibling_recovery_welcome_for_ratchet_tree_fetch(
        &mut self,
        message_id: &MessageId,
        sender_slot: DeviceSlotId,
        welcome_envelope: &SiblingRecoveryMessage,
        expected_grant: &ExpectedSiblingRecoveryGrant,
        created_at: Option<Timestamp>,
    ) -> AccountResult<RatchetTreeFetchInspection> {
        Ok(self
            .session
            .inspect_sibling_recovery_welcome_for_ratchet_tree_fetch(
                message_id,
                sender_slot,
                welcome_envelope,
                expected_grant,
                created_at,
            )?)
    }

    /// Admit a `kind 479` `recovery_welcome` against an active durable grant,
    /// applying hybrid auto-install vs `AwaitingConfirmation`.
    pub async fn join_sibling_recovery_welcome(
        &mut self,
        message_id: &MessageId,
        sender_slot: DeviceSlotId,
        welcome_envelope: &SiblingRecoveryMessage,
        expected_grant: &ExpectedSiblingRecoveryGrant,
        ratchet_tree: Option<&[u8]>,
        created_at: Option<Timestamp>,
    ) -> AccountResult<SiblingRecoveryJoinOutcome> {
        Ok(self
            .session
            .join_sibling_recovery_welcome(
                message_id,
                sender_slot,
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

    /// Whether a `kind 479` sibling recovery Welcome carrying `request_id` was
    /// durably installed into `group_id`.
    pub fn sibling_recovery_request_installed(
        &self,
        group_id: &GroupId,
        request_id: &[u8; 32],
    ) -> AccountResult<bool> {
        Ok(self
            .session
            .sibling_recovery_request_installed(group_id, request_id)?)
    }

    /// Whether `group_id` is currently eligible to build a requester-side
    /// `kind 479` `Probe`.
    pub fn is_sibling_recovery_probe_eligible(&self, group_id: &GroupId) -> bool {
        self.session.is_sibling_recovery_probe_eligible(group_id)
    }

    /// Estimate the raw byte size of an inline `SiblingWelcome` for a
    /// `RecoverMembers` commit on `group_id` before staging it.
    pub fn estimate_inline_sibling_recovery_welcome_bytes(
        &self,
        group_id: &GroupId,
    ) -> AccountResult<usize> {
        Ok(self
            .session
            .estimate_inline_sibling_recovery_welcome_bytes(group_id)?)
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

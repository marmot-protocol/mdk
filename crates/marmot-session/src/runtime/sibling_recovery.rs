//! Trusted device-group sibling chat healing (`kind 479`, `mdk#5252`):
//! runtime forwards to the engine's sibling-recovery methods, Policy A
//! out-of-band Blossom ratchet-tree upload for `RecoverMembers` commits, and
//! startup/maintenance retirement of expired stored sibling-recovery offers.

use cgka_traits::app_components::{DeviceRosterV1, DeviceSlotId};
use cgka_traits::ratchet_tree_reference::OutboundRatchetTreeMode;
use cgka_traits::storage::OutboundFanoutStorage as _;
use cgka_traits::transport::Timestamp;
use cgka_traits::{
    EngineError, EpochId, FanoutMlsState, GroupId, KeyPackage, MessageId, MessageState,
    OutboundFanout, TransportAdapter,
};

use super::{AccountDeviceEffects, AccountDeviceRuntime, AccountError, AccountResult, PublishWork};
use crate::key_package::KeyPackagePublisher;
use crate::routing::TransportRoutingPolicy;
use crate::session::{
    ExpectedSiblingRecoveryGrant, MAX_SIBLING_RECOVERY_BODY_BYTES, OwedSiblingWelcome,
    RatchetTreeFetchInspection, SessionEffects, SessionError, SessionSiblingRecoveryStageOutcome,
    SiblingRecoveryGrant, SiblingRecoveryIneligibleReason, SiblingRecoveryJoinOutcome,
    SiblingRecoveryMessage, SiblingRecoveryProbe, SiblingRecoveryProbeEvaluation,
};

/// Current lifecycle status of a coordinator-staged `kind 479` `RecoverMembers`
/// commit, used to confirm post-commit delta history handoff and clean up
/// withdrawn or refused commits without infinite polling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SiblingRecoveryCommitStatus {
    /// Commit is still awaiting relay confirmation.
    Pending,
    /// Commit confirmed (`Processed` / `FanoutMlsState::Confirmed`).
    Confirmed,
    /// Commit rolled back or failed with zero relays accepting it; safe to
    /// restore coordinator cooldown.
    RolledBackUnexposed,
    /// Commit failed, lost convergence, or was invalidated after relay
    /// exposure; clear pending tracking while preserving cooldown.
    FailedOrWithdrawn,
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
    /// Coordinator is no longer eligible to serve this grant.
    Ineligible(SiblingRecoveryIneligibleReason),
}

enum StagedExternalOutcome {
    Ready {
        commit_id: MessageId,
        effects: SessionEffects,
    },
    AlreadyConverged,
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

    #[expect(
        clippy::too_many_arguments,
        reason = "external ratchet-tree staging binds group, roster, requester slot, probed anchor, grant, upload endpoints, and inline fallback eligibility"
    )]
    async fn stage_external_sibling_recovery_grant(
        &mut self,
        group_id: &GroupId,
        roster: &DeviceRosterV1,
        requester_slot: DeviceSlotId,
        probe_epoch: EpochId,
        probe_authenticator_hash: [u8; 32],
        grant: &SiblingRecoveryGrant,
        endpoints: &[String],
        allow_inline_fallback: bool,
    ) -> AccountResult<StagedExternalOutcome> {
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
                return Ok(StagedExternalOutcome::AlreadyConverged);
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
            .outbound_blob_for_commit(group_id, &ext_commit_id)?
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
                    self.forget_sealing_commit(ext_pending);
                    let rb = self.session.publish_failed(ext_pending).await?;
                    let _ = self.publish_session_effects(rb).await;
                    self.note_ratchet_tree_custody_changed();
                    return Err(error.into());
                }
                self.forget_sealing_commit(ext_pending);
                self.note_ratchet_tree_custody_changed();
                Ok(StagedExternalOutcome::Ready {
                    commit_id: ext_commit_id,
                    effects: ext_effects,
                })
            }
            Err(AccountError::RatchetTreeBlobUploadFailed) => {
                self.forget_sealing_commit(ext_pending);
                let rb = self.session.publish_failed(ext_pending).await?;
                let _ = self.publish_session_effects(rb).await;
                self.note_ratchet_tree_custody_changed();
                if !allow_inline_fallback {
                    return Err(AccountError::RatchetTreeBlobUploadFailed);
                }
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
                        Ok(StagedExternalOutcome::AlreadyConverged)
                    }
                    SessionSiblingRecoveryStageOutcome::Ineligible(reason) => {
                        Ok(StagedExternalOutcome::Ineligible(reason))
                    }
                    SessionSiblingRecoveryStageOutcome::Staged(inline_effects) => {
                        let commit_id = inline_effects
                            .publish
                            .iter()
                            .find_map(|work| match work {
                                PublishWork::GroupEvolution { msg, .. } => Some(msg.id.clone()),
                                _ => None,
                            })
                            .ok_or_else(|| {
                                EngineError::Backend(
                                    "inline fallback sibling recovery missing evolution".into(),
                                )
                            })?;
                        Ok(StagedExternalOutcome::Ready {
                            commit_id,
                            effects: *inline_effects,
                        })
                    }
                }
            }
            Err(error) => {
                self.forget_sealing_commit(ext_pending);
                let rb = self.session.publish_failed(ext_pending).await?;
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
        let endpoints = self.ratchet_tree_upload_endpoints(Some(group_id));
        let supports_ref = self
            .session
            .private_key_package_supports_ratchet_tree_reference(&grant.key_package)
            .unwrap_or(false);
        let can_use_external = !endpoints.is_empty() && supports_ref;

        // Pre-stage Policy A check: estimate inline welcome size from the
        // current ratchet tree before staging inline, so trees exceeding the
        // 64 KiB threshold, device-group relay limits, or the 256 KiB
        // `kind 479` JSON cap go directly to Blossom external delivery without
        // failing inline envelope encoding first.
        let staged = if can_use_external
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
                    group_id,
                    roster,
                    requester_slot,
                    probe_epoch,
                    probe_authenticator_hash,
                    grant,
                    &endpoints,
                    inline_explicitly_admitted && !exceeds_envelope_cap,
                )
                .await?
            } else {
                self.stage_inline_or_upgrade_sibling_recovery_grant(
                    group_id,
                    roster,
                    requester_slot,
                    probe_epoch,
                    probe_authenticator_hash,
                    grant,
                    device_group_id,
                    &endpoints,
                    can_use_external,
                )
                .await?
            }
        } else {
            self.stage_inline_or_upgrade_sibling_recovery_grant(
                group_id,
                roster,
                requester_slot,
                probe_epoch,
                probe_authenticator_hash,
                grant,
                device_group_id,
                &endpoints,
                can_use_external,
            )
            .await?
        };
        let (commit_id, effects) = match staged {
            StagedExternalOutcome::Ready { commit_id, effects } => (commit_id, effects),
            StagedExternalOutcome::AlreadyConverged => {
                return Ok(SiblingRecoveryPublishOutcome::AlreadyConverged);
            }
            StagedExternalOutcome::Ineligible(reason) => {
                return Ok(SiblingRecoveryPublishOutcome::Ineligible(reason));
            }
        };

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

    #[expect(
        clippy::too_many_arguments,
        reason = "inline staging with external-tree fallback carries group, roster, requester slot, anchor, grant, device group, and upload endpoints"
    )]
    async fn stage_inline_or_upgrade_sibling_recovery_grant(
        &mut self,
        group_id: &GroupId,
        roster: &DeviceRosterV1,
        requester_slot: DeviceSlotId,
        probe_epoch: EpochId,
        probe_authenticator_hash: [u8; 32],
        grant: &SiblingRecoveryGrant,
        device_group_id: Option<&GroupId>,
        endpoints: &[String],
        can_use_external: bool,
    ) -> AccountResult<StagedExternalOutcome> {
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
            .await;
        let initial = match initial {
            Ok(outcome) => outcome,
            Err(SessionError::Engine(EngineError::Serialize(ref msg)))
                if can_use_external && msg.contains("exceeds byte limit") =>
            {
                return self
                    .stage_external_sibling_recovery_grant(
                        group_id,
                        roster,
                        requester_slot,
                        probe_epoch,
                        probe_authenticator_hash,
                        grant,
                        endpoints,
                        false,
                    )
                    .await;
            }
            Err(error) => return Err(error.into()),
        };
        let effects = match initial {
            SessionSiblingRecoveryStageOutcome::AlreadyConverged => {
                return Ok(StagedExternalOutcome::AlreadyConverged);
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
        if can_use_external
            && let Some(json_bytes) = self
                .session
                .staged_sibling_recovery_welcome_bytes(group_id, &commit_id)?
        {
            let raw_equiv = json_bytes.saturating_mul(3) / 4;
            let (needs_external_tree, inline_explicitly_admitted) = self
                .evaluate_sibling_welcome_delivery(device_group_id, raw_equiv)
                .await;
            if needs_external_tree {
                let rollback = self.session.publish_failed(pending).await?;
                let _ = self.publish_session_effects(rollback).await?;
                return self
                    .stage_external_sibling_recovery_grant(
                        group_id,
                        roster,
                        requester_slot,
                        probe_epoch,
                        probe_authenticator_hash,
                        grant,
                        endpoints,
                        inline_explicitly_admitted,
                    )
                    .await;
            }
        }
        Ok(StagedExternalOutcome::Ready { commit_id, effects })
    }

    /// Inspect the current durable status of a coordinator-staged `kind 479`
    /// `RecoverMembers` commit so the app can confirm delta history or clear
    /// withdrawn/failed commits without polling forever.
    pub fn sibling_recovery_commit_status(
        &self,
        commit_id: &MessageId,
    ) -> AccountResult<SiblingRecoveryCommitStatus> {
        let fanout = self
            .session
            .storage
            .outbound_fanout(commit_id)
            .map_err(SessionError::from)?;
        match fanout.as_ref().map(OutboundFanout::mls_state) {
            Some(FanoutMlsState::Pending(_)) => {
                return Ok(SiblingRecoveryCommitStatus::Pending);
            }
            Some(FanoutMlsState::Confirmed) => {
                return Ok(SiblingRecoveryCommitStatus::Confirmed);
            }
            Some(FanoutMlsState::RolledBack) => {
                return Ok(
                    if fanout
                        .as_ref()
                        .is_none_or(|f| f.outcome().accepted_targets == 0)
                    {
                        SiblingRecoveryCommitStatus::RolledBackUnexposed
                    } else {
                        SiblingRecoveryCommitStatus::FailedOrWithdrawn
                    },
                );
            }
            _ => {}
        }
        if self.commit_withdrawn(commit_id)? {
            return Ok(SiblingRecoveryCommitStatus::FailedOrWithdrawn);
        }
        match self.session.stored_message_state(commit_id)? {
            Some(MessageState::Processed) => Ok(SiblingRecoveryCommitStatus::Confirmed),
            // No active `OutboundFanout` remains and the commit is not
            // `Processed`: `publish_failed` leaves the commit's stored row in
            // `Sent` while retiring/rolling back its fanout, matching
            // `reconcile_recovery_commit`.
            _ => Ok(
                if fanout
                    .as_ref()
                    .is_none_or(|f| f.outcome().accepted_targets == 0)
                {
                    SiblingRecoveryCommitStatus::RolledBackUnexposed
                } else {
                    SiblingRecoveryCommitStatus::FailedOrWithdrawn
                },
            ),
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

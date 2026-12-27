//! Group creation, host mutations, invite size probing, convergence
//! advancement, delivery ingest, and session effect publication.

use super::*;

/// Who asked for a send: the host, for a group change (mdk#2332), or anything
/// else, whose commits name no host change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SendOrigin {
    Host,
    Automatic,
}

/// A locally staged commit whose transport publication has not started.
///
/// Keeping the pending handle beside the extracted Welcomes lets callers
/// either publish the commit after durable Welcome-intent persistence or roll
/// the staged MLS change back while external exposure is still impossible.
#[must_use = "a prepared commit must be published or rolled back; dropping it strands the staged MLS commit"]
pub struct PreparedSessionCommit {
    pub(super) effects: SessionEffects,
    pub(super) welcomes: Vec<TransportMessage>,
    pub(super) raw_welcomes: Vec<OutboundWelcome>,
    pub(super) pending: PendingStateRef,
}

/// Result of accepting an intent at the pre-publication boundary.
///
/// Convergence may durably queue an invite without staging an MLS commit. That
/// is successful `AcceptedPending` work, not a malformed prepared commit.
pub enum PreparedSessionSend {
    Commit(PreparedSessionCommit),
    Queued(SessionEffects),
    /// The invite's commit fit none of its group relays' known size limits, or
    /// one of its Welcomes fit none of its invitee's inbox relays' (mdk#2334).
    /// It was rolled back with nothing sent; the effects carry its rollback and
    /// one [`PublishFailure`] naming the oversized artifact.
    Refused(Box<AccountDeviceEffects>),
}

impl PreparedSessionCommit {
    pub fn effects(&self) -> &SessionEffects {
        &self.effects
    }

    pub fn welcomes(&self) -> &[TransportMessage] {
        &self.welcomes
    }

    pub fn into_effects_and_welcomes(self) -> (SessionEffects, Vec<TransportMessage>) {
        (self.effects, self.welcomes)
    }

    fn into_parts(self) -> (SessionEffects, Vec<TransportMessage>, PendingStateRef) {
        (self.effects, self.welcomes, self.pending)
    }
}

impl<A, R, K> AccountDeviceRuntime<A, R, K>
where
    A: TransportAdapter,
    R: TransportRoutingPolicy,
    K: KeyPackagePublisher,
{
    pub async fn ingest_unsealed_welcome_with_ratchet_tree(
        &mut self,
        msg: TransportMessage,
        peeled: cgka_traits::ingest::PeeledMessage,
        ratchet_tree: Option<&[u8]>,
    ) -> AccountResult<AccountIngestEffects> {
        let ingested = self
            .session
            .ingest_unsealed_welcome_with_ratchet_tree(msg, peeled, ratchet_tree)
            .await?;
        self.publish_welcome_ingest(ingested).await
    }

    pub async fn settle_rejected_welcome_delivery(
        &mut self,
        msg: &TransportMessage,
        peeled: Option<&cgka_traits::ingest::PeeledMessage>,
        error: EngineError,
    ) -> AccountResult<AccountIngestEffects> {
        let ingested = self
            .session
            .settle_rejected_welcome_delivery(msg, peeled, error)
            .await?;
        self.publish_welcome_ingest(ingested).await
    }

    async fn publish_welcome_ingest(
        &mut self,
        ingested: IngestEffects,
    ) -> AccountResult<AccountIngestEffects> {
        Ok(AccountIngestEffects {
            outcome: ingested.outcome,
            left_object_unpersisted: ingested.left_object_unpersisted,
            effects: self.publish_session_effects(ingested.effects).await?,
            deferred_ratchet_tree_welcome: ingested.deferred_ratchet_tree_welcome,
        })
    }

    pub async fn create_group(
        &mut self,
        request: CreateGroupRequest,
    ) -> AccountResult<(GroupId, AccountDeviceEffects)> {
        let CreateGroupEffects { group_id, effects } = self.session.create_group(request).await?;
        self.note_founding_welcomes(&effects);
        let effects = self.publish_session_effects(effects).await?;
        Ok((group_id, effects))
    }

    pub fn constructable_capabilities(
        &self,
        key_packages: &[cgka_traits::engine::KeyPackage],
    ) -> AccountResult<cgka_traits::capabilities::GroupCapabilities> {
        Ok(self.session.constructable_capabilities(key_packages)?)
    }

    pub async fn create_group_with_audit_context(
        &mut self,
        request: CreateGroupRequest,
        context: AuditEventContext,
    ) -> AccountResult<(GroupId, AccountDeviceEffects)> {
        let CreateGroupEffects { group_id, effects } = self
            .prepare_create_group_with_audit_context(request, context.clone())
            .await?;
        let effects = self
            .publish_prepared_session_effects_with_audit_context(effects, context)
            .await?;
        Ok((group_id, effects))
    }

    /// Prepare group creation without performing transport side effects.
    ///
    /// The application runtime uses this seam to durably record every
    /// current-profile founding Welcome obligation before the first publish
    /// attempt. Callers must subsequently pass the returned effects to
    /// [`Self::publish_prepared_session_effects_with_audit_context`].
    pub async fn prepare_create_group_with_audit_context(
        &mut self,
        request: CreateGroupRequest,
        context: AuditEventContext,
    ) -> AccountResult<CreateGroupEffects> {
        self.prepare_create_group_with_optional_app_components_and_audit_context(
            request,
            Vec::new(),
            context,
        )
        .await
    }

    /// A founder's Welcome that fits none of the relays its publish would
    /// reach refuses the create before anything is written, with
    /// `EngineError::EventTooLarge` (mdk#2334). Those relays' limits are
    /// warmed first, so the check inside the create waits on nothing
    /// (mdk#3499).
    pub async fn prepare_create_group_with_optional_app_components_and_audit_context(
        &mut self,
        request: CreateGroupRequest,
        optional_app_components: Vec<cgka_traits::app_components::AppComponentData>,
        context: AuditEventContext,
    ) -> AccountResult<CreateGroupEffects> {
        let recipients = key_package_recipients(&request.members);
        let welcome_check = self.prepare_welcome_size_check(&recipients).await;
        let welcome_sizes = welcome_check.sizes(&self.routing);
        let created = self
            .session
            .create_group_with_optional_app_components_and_pow_and_audit_context(
                request,
                optional_app_components,
                Some(&welcome_sizes),
                &welcome_check.pow_targets,
                context,
            )
            .await?;
        self.note_founding_welcomes(&created.effects);
        Ok(created)
    }

    /// Prepare a chat whose founding Add includes authenticated private sibling KeyPackages.
    /// The ordinary founders' Welcomes are checked as for
    /// [`Self::prepare_create_group_with_optional_app_components_and_audit_context`].
    pub async fn prepare_create_group_with_siblings_and_audit_context(
        &mut self,
        request: CreateGroupRequest,
        optional_app_components: Vec<cgka_traits::app_components::AppComponentData>,
        siblings: Vec<cgka_traits::engine::SiblingKeyPackage>,
        context: AuditEventContext,
    ) -> AccountResult<CreateGroupEffects> {
        self.prepare_create_group_with_optional_group_id_and_siblings_and_audit_context(
            request,
            optional_app_components,
            siblings,
            None,
            context,
        )
        .await
    }

    /// Variant of [`Self::prepare_create_group_with_siblings_and_audit_context`] allowing
    /// a pre-allocated `chosen_group_id`.
    pub async fn prepare_create_group_with_optional_group_id_and_siblings_and_audit_context(
        &mut self,
        request: CreateGroupRequest,
        optional_app_components: Vec<cgka_traits::app_components::AppComponentData>,
        siblings: Vec<cgka_traits::engine::SiblingKeyPackage>,
        chosen_group_id: Option<GroupId>,
        context: AuditEventContext,
    ) -> AccountResult<CreateGroupEffects> {
        self.prepare_create_group_with_optional_group_id_and_ciphersuite_and_siblings_and_audit_context(
            request,
            None,
            optional_app_components,
            siblings,
            chosen_group_id,
            context,
        )
        .await
    }

    /// Variant of [`Self::prepare_create_group_with_optional_group_id_and_siblings_and_audit_context`]
    /// creating the founding group under an explicit supported `ciphersuite`.
    pub async fn prepare_create_group_with_optional_group_id_and_ciphersuite_and_siblings_and_audit_context(
        &mut self,
        request: CreateGroupRequest,
        ciphersuite: Option<u16>,
        optional_app_components: Vec<cgka_traits::app_components::AppComponentData>,
        siblings: Vec<cgka_traits::engine::SiblingKeyPackage>,
        chosen_group_id: Option<GroupId>,
        context: AuditEventContext,
    ) -> AccountResult<CreateGroupEffects> {
        let mut recipients = key_package_recipients(&request.members);
        if !siblings.is_empty() {
            recipients.push(self.session.self_id());
        }
        let welcome_check = self.prepare_welcome_size_check(&recipients).await;
        let welcome_sizes = welcome_check.sizes(&self.routing);
        let created = self
            .session
            .prepare_create_group_with_optional_group_id_and_ciphersuite_and_siblings_and_pow_and_audit_context(
                request,
                ciphersuite,
                optional_app_components,
                siblings,
                chosen_group_id,
                crate::session::FoundingWelcomeOptions {
                    size_check: Some(&welcome_sizes),
                    pow_targets: &welcome_check.pow_targets,
                },
                context,
            )
            .await?;
        self.note_founding_welcomes(&created.effects);
        Ok(created)
    }

    pub fn validate_legacy_invitees_for_founded_group(
        &self,
        full_req: &CreateGroupRequest,
        ciphersuite: Option<u16>,
        optional_app_components: &[cgka_traits::app_components::AppComponentData],
        founding_members: &[KeyPackage],
        legacy_members: &[KeyPackage],
    ) -> AccountResult<()> {
        Ok(self.session.validate_legacy_invitees_for_founded_group(
            full_req,
            ciphersuite,
            optional_app_components,
            founding_members,
            legacy_members,
        )?)
    }

    pub fn measure_founding_inline_welcomes(
        &self,
        request: CreateGroupRequest,
        ciphersuite: Option<u16>,
        optional_app_components: Vec<cgka_traits::app_components::AppComponentData>,
        siblings: Vec<cgka_traits::engine::SiblingKeyPackage>,
    ) -> AccountResult<FoundingInlineMeasurement> {
        Ok(self.session.measure_founding_inline_welcomes(
            request,
            ciphersuite,
            optional_app_components,
            siblings,
        )?)
    }

    pub fn prepare_founding_create_reference(
        &self,
        request: CreateGroupRequest,
        ciphersuite: Option<u16>,
        optional_app_components: Vec<cgka_traits::app_components::AppComponentData>,
        siblings: Vec<cgka_traits::engine::SiblingKeyPackage>,
    ) -> AccountResult<SessionPreparedFoundingCreate> {
        Ok(self.session.prepare_founding_create_reference(
            request,
            ciphersuite,
            optional_app_components,
            siblings,
        )?)
    }

    pub async fn commit_prepared_founding_create_with_audit_context(
        &mut self,
        prepared: SessionPreparedFoundingCreate,
        recipients: &[MemberId],
        context: AuditEventContext,
    ) -> AccountResult<CreateGroupEffects> {
        let welcome_check = self.prepare_welcome_size_check(recipients).await;
        let welcome_sizes = welcome_check.sizes(&self.routing);
        let created = self
            .session
            .commit_prepared_founding_create_with_pow_and_audit_context(
                prepared,
                Some(&welcome_sizes),
                &welcome_check.pow_targets,
                context,
            )
            .await?;
        self.note_founding_welcomes(&created.effects);
        Ok(created)
    }

    pub fn abort_prepared_founding_create(
        &self,
        prepared: SessionPreparedFoundingCreate,
        reason: &str,
    ) -> AccountResult<()> {
        Ok(self
            .session
            .abort_prepared_founding_create(prepared, reason)?)
    }

    /// Prepare creation of a group under a group id chosen before it exists,
    /// as a device link needs; a device group's founding Add sets the linked
    /// device's entry by `roster_update`. Publish the effects as for
    /// [`Self::prepare_create_group_with_audit_context`].
    pub async fn prepare_create_group_with_chosen_id_and_audit_context(
        &mut self,
        request: CreateGroupRequest,
        group_id: GroupId,
        roster_update: Option<Vec<u8>>,
        welcome_deliver_until: Timestamp,
        context: AuditEventContext,
    ) -> AccountResult<CreateGroupEffects> {
        let ciphersuite = self.session.ciphersuite_id();
        self.prepare_create_group_with_chosen_id_and_ciphersuite_and_audit_context(
            request,
            group_id,
            ciphersuite,
            roster_update,
            welcome_deliver_until,
            context,
        )
        .await
    }

    /// [`Self::prepare_create_group_with_chosen_id_and_audit_context`] under an
    /// explicit supported MLS `ciphersuite`.
    pub async fn prepare_create_group_with_chosen_id_and_ciphersuite_and_audit_context(
        &mut self,
        request: CreateGroupRequest,
        group_id: GroupId,
        ciphersuite: u16,
        roster_update: Option<Vec<u8>>,
        welcome_deliver_until: Timestamp,
        context: AuditEventContext,
    ) -> AccountResult<CreateGroupEffects> {
        let created = self
            .session
            .create_group_with_chosen_id_and_ciphersuite_and_audit_context(
                request,
                group_id,
                ciphersuite,
                roster_update,
                welcome_deliver_until,
                context,
            )
            .await?;
        self.note_founding_welcomes(&created.effects);
        Ok(created)
    }

    /// Publish effects returned by
    /// [`Self::prepare_create_group_with_audit_context`].
    pub async fn publish_prepared_session_effects_with_audit_context(
        &mut self,
        effects: SessionEffects,
        context: AuditEventContext,
    ) -> AccountResult<AccountDeviceEffects> {
        self.publish_session_effects_with_audit_context(effects, Some(context))
            .await
    }

    pub async fn send(&mut self, intent: SendIntent) -> AccountResult<AccountDeviceEffects> {
        self.warm_invite_size_limits(&intent).await;
        let disposition_group = match &intent {
            SendIntent::AppMessage { group_id, .. } => Some(group_id.clone()),
            _ => None,
        };
        let accept_started = Instant::now();
        self.record_commit_refusals_before_disband(&intent)?;
        let effects = self.session.send(intent).await?;
        self.publish_accepted(effects, None, accept_started, disposition_group)
            .await
    }

    pub async fn send_with_audit_context(
        &mut self,
        intent: SendIntent,
        context: AuditEventContext,
    ) -> AccountResult<AccountDeviceEffects> {
        self.send_with_audit_context_from(
            intent,
            context,
            SendOrigin::Automatic,
            OutboundRatchetTreeMode::Inline,
        )
        .await
    }

    /// Send a group change the host asked for, as
    /// [`Self::send_with_audit_context`] does. A commit staged at once names
    /// the change on its frozen fanout, so a rollback after this call returns
    /// is recorded as not delivered (mdk#2332); see
    /// [`Self::group_changes_not_delivered`].
    pub async fn send_host_change_with_audit_context(
        &mut self,
        intent: SendIntent,
        context: AuditEventContext,
    ) -> AccountResult<AccountDeviceEffects> {
        self.send_with_audit_context_from(
            intent,
            context,
            SendOrigin::Host,
            OutboundRatchetTreeMode::Inline,
        )
        .await
    }

    pub async fn send_host_change_with_ratchet_tree_mode_and_audit_context(
        &mut self,
        intent: SendIntent,
        ratchet_tree_mode: OutboundRatchetTreeMode,
        context: AuditEventContext,
    ) -> AccountResult<AccountDeviceEffects> {
        self.send_with_audit_context_from(intent, context, SendOrigin::Host, ratchet_tree_mode)
            .await
    }

    async fn send_with_audit_context_from(
        &mut self,
        intent: SendIntent,
        context: AuditEventContext,
        origin: SendOrigin,
        ratchet_tree_mode: OutboundRatchetTreeMode,
    ) -> AccountResult<AccountDeviceEffects> {
        self.warm_invite_size_limits(&intent).await;
        let disposition_group = match &intent {
            SendIntent::AppMessage { group_id, .. } => Some(group_id.clone()),
            _ => None,
        };
        let accept_started = Instant::now();
        self.record_commit_refusals_before_disband(&intent)?;
        let effects = self
            .send_session_intent(intent, context.clone(), origin, ratchet_tree_mode)
            .await?;
        self.publish_accepted(effects, Some(context), accept_started, disposition_group)
            .await
    }

    /// Activate `marmot.member.account-identity-proof.v3` (`0x8011`) on an
    /// existing current-profile group and publish the staged commit through
    /// the normal session effect pipeline.
    pub async fn enable_account_identity_proof_v3_with_audit_context(
        &mut self,
        group_id: &GroupId,
        drop_v2: bool,
        context: AuditEventContext,
    ) -> AccountResult<AccountDeviceEffects> {
        let accept_started = Instant::now();
        let effects = self
            .session
            .enable_account_identity_proof_v3_with_audit_context(
                group_id,
                drop_v2,
                Some(context.clone()),
            )
            .await?;
        self.publish_accepted(effects, Some(context), accept_started, None)
            .await
    }

    /// Accept an outbound commit intent without publishing it.
    ///
    /// A ready group returns a staged commit with extracted Welcome payloads;
    /// unsettled convergence returns the durable queued effects instead. For a
    /// staged commit, the caller must record exact Welcome delivery obligations
    /// before [`Self::publish_prepared_session_effects_with_audit_context`]
    /// exposes the commit on the wire. An invite whose commit or Welcome fits
    /// none of its relays' known limits is rolled back here instead, unsent,
    /// as [`PreparedSessionSend::Refused`]. A queued invite is judged by the
    /// same check when it drains, before its commit is published, and one
    /// that fits none is retired unsent as `QueuedIntentRefused`.
    pub async fn confirm_commit_without_publish_with_audit_context(
        &mut self,
        intent: SendIntent,
        context: AuditEventContext,
    ) -> AccountResult<PreparedSessionSend> {
        let prepared = self
            .confirm_commit_without_publish_from(
                intent,
                context,
                SendOrigin::Automatic,
                OutboundRatchetTreeMode::Inline,
                &[],
            )
            .await?;
        Ok(self.hand_off_prepared_send(prepared))
    }

    /// Accept a group change the host asked for without publishing it, as
    /// [`Self::confirm_commit_without_publish_with_audit_context`] does. A
    /// staged commit names the change on its frozen fanout (mdk#2332).
    pub async fn confirm_host_change_without_publish_with_audit_context(
        &mut self,
        intent: SendIntent,
        context: AuditEventContext,
    ) -> AccountResult<PreparedSessionSend> {
        self.confirm_host_change_without_publish_with_ratchet_tree_mode_and_audit_context(
            intent,
            OutboundRatchetTreeMode::Inline,
            &[],
            context,
        )
        .await
    }

    pub async fn confirm_host_change_without_publish_with_ratchet_tree_mode_and_audit_context(
        &mut self,
        intent: SendIntent,
        ratchet_tree_mode: OutboundRatchetTreeMode,
        reference_upload_endpoints: &[String],
        context: AuditEventContext,
    ) -> AccountResult<PreparedSessionSend> {
        let prepared = self
            .confirm_commit_without_publish_from(
                intent,
                context,
                SendOrigin::Host,
                ratchet_tree_mode,
                reference_upload_endpoints,
            )
            .await?;
        Ok(self.hand_off_prepared_send(prepared))
    }

    fn hand_off_prepared_send(&mut self, prepared: PreparedSessionSend) -> PreparedSessionSend {
        if let PreparedSessionSend::Commit(commit) = &prepared {
            self.forget_sealing_commit(commit.pending);
        }
        prepared
    }

    async fn confirm_commit_without_publish_from(
        &mut self,
        intent: SendIntent,
        context: AuditEventContext,
        origin: SendOrigin,
        ratchet_tree_mode: OutboundRatchetTreeMode,
        reference_upload_endpoints: &[String],
    ) -> AccountResult<PreparedSessionSend> {
        if !supports_deferred_commit_publish(&intent) {
            return Err(cgka_traits::EngineError::Other(
                "deferred-publish acceptance requires a commit-producing or durably queued intent"
                    .into(),
            )
            .into());
        }
        // Only an invite: other commits that carry Welcomes (recovery, own
        // devices) keep their own handling of a Welcome that cannot be sent.
        let invite_group_id = match &intent {
            SendIntent::Invite { group_id, .. } => Some(group_id.clone()),
            _ => None,
        };
        let invite = invite_group_id.is_some();
        self.warm_invite_size_limits(&intent).await;
        let session_effects = self
            .send_session_intent(intent, context, origin, ratchet_tree_mode)
            .await?;
        // Register any newly staged ExternalReference commit in `sealing_commits`
        // BEFORE awaiting probe Welcome sealing so dropping this future while
        // the signer is pending still recovers cleanly via maintenance.
        if session_effects.queued.is_empty()
            && ratchet_tree_mode
                == cgka_traits::ratchet_tree_reference::OutboundRatchetTreeMode::ExternalReference
            && let Some(pending) = session_effects.publish.iter().find_map(|work| match work {
                PublishWork::GroupEvolution { pending, .. }
                | PublishWork::GroupCreated { pending, .. } => Some(*pending),
                _ => None,
            })
        {
            self.note_sealing_commit(pending);
        }
        let reference_probe_welcomes = if session_effects.queued.is_empty()
            && let Some(group_id) = invite_group_id.as_ref()
            && ratchet_tree_mode
                == cgka_traits::ratchet_tree_reference::OutboundRatchetTreeMode::ExternalReference
        {
            self.seal_reference_invite_size_probes(
                group_id,
                &session_effects,
                reference_upload_endpoints,
            )
            .await
        } else {
            Vec::new()
        };
        let prepared = self
            .classify_prepared_session_send_with_mode(session_effects, ratchet_tree_mode)
            .await?;
        let PreparedSessionSend::Commit(commit) = prepared else {
            return Ok(prepared);
        };
        let oversized = if invite {
            if ratchet_tree_mode
                == cgka_traits::ratchet_tree_reference::OutboundRatchetTreeMode::ExternalReference
            {
                self.oversized_invite_with_welcomes(&commit, &reference_probe_welcomes)
            } else {
                self.oversized_invite(&commit)
            }
        } else {
            None
        };
        if let Some((message_id, refusal)) = oversized {
            // This invite will never get a fanout. Retain its sealed ids for
            // the refusal audit, then retire the rows with the commit.
            if let Some(seals) = self.prepared_welcome_seals.remove(&commit.pending) {
                match self.session.bind_sealed_welcomes(&seals.sealed, None) {
                    Ok(()) => {
                        self.note_retained_welcomes(commit.welcomes().iter(), Some(&seals.audited))
                    }
                    Err(error) => log_refused_welcome_bind(&error),
                }
            }
            let oversized = refusal.oversized;
            let mut output = self
                .rollback_prepared_session_commit_refused(commit, Some(refusal))
                .await?;
            output
                .failures
                .insert(0, refused_before_publishing(message_id, oversized));
            return Ok(PreparedSessionSend::Refused(Box::new(output)));
        }
        Ok(PreparedSessionSend::Commit(commit))
    }

    /// The commit's id and the oversized artifact when an invite must be
    /// refused before its commit is published (mdk#2334); see
    /// [`Self::oversized_invite_events`].
    fn oversized_invite(
        &self,
        prepared: &PreparedSessionCommit,
    ) -> Option<(cgka_traits::MessageId, InviteRefusal)> {
        self.oversized_invite_with_welcomes(prepared, &prepared.welcomes)
    }

    /// Variant of [`Self::oversized_invite`] accepting explicitly sealed
    /// Welcomes (used for external-reference invites probed before Blossom
    /// upload).
    fn oversized_invite_with_welcomes(
        &self,
        prepared: &PreparedSessionCommit,
        welcomes: &[TransportMessage],
    ) -> Option<(cgka_traits::MessageId, InviteRefusal)> {
        let commit = prepared
            .effects
            .publish
            .iter()
            .find_map(|work| match work {
                PublishWork::GroupEvolution { msg, pending, .. }
                    if *pending == prepared.pending =>
                {
                    Some(msg)
                }
                _ => None,
            })?;
        let refusal = self.oversized_invite_events(commit, welcomes)?;
        Some((commit.id.clone(), refusal))
    }

    fn attach_reference_to_welcomes(
        welcomes: &[OutboundWelcome],
        reference: &RatchetTreeReference,
    ) -> Vec<OutboundWelcome> {
        welcomes
            .iter()
            .cloned()
            .map(|mut welcome| {
                welcome
                    .metadata
                    .get_or_insert_with(|| cgka_traits::WelcomeMetadata {
                        key_package_event_id: cgka_traits::MessageId::new(Vec::new()),
                        key_package_ref: None,
                        relays: Vec::new(),
                        ratchet_tree_reference: None,
                        pq_wrap: None,
                    })
                    .ratchet_tree_reference = Some(reference.clone());
                welcome
            })
            .collect()
    }

    fn build_probe_welcomes(
        publish: &[PublishWork],
        reference: &RatchetTreeReference,
    ) -> Vec<OutboundWelcome> {
        let raw: Vec<OutboundWelcome> = publish
            .iter()
            .flat_map(|work| match work {
                PublishWork::GroupEvolution { welcomes, .. }
                | PublishWork::GroupCreated { welcomes, .. } => welcomes.iter(),
                _ => [].iter(),
            })
            .cloned()
            .collect();
        Self::attach_reference_to_welcomes(&raw, reference)
    }

    async fn seal_reference_invite_size_probes(
        &self,
        group_id: &GroupId,
        effects: &SessionEffects,
        reference_upload_endpoints: &[String],
    ) -> Vec<TransportMessage> {
        let Some(commit_id) = effects.publish.iter().find_map(|work| match work {
            PublishWork::GroupEvolution { msg, .. } => Some(&msg.id),
            _ => None,
        }) else {
            return Vec::new();
        };
        let Ok(Some(blob)) = self
            .session
            .ratchet_tree_custody()
            .outbound_blob_for_commit(group_id, commit_id)
        else {
            return Vec::new();
        };
        let locators = RatchetTreeLocator::canonical_blossom_v1_list(
            reference_upload_endpoints,
            &blob.blob_sha256,
        );
        if locators.is_empty() {
            return Vec::new();
        }
        let available_until = self
            .wall_clock
            .now()
            .0
            .saturating_add(self.ratchet_tree_custody().policy().retention_secs);
        let probe_ref = RatchetTreeReference {
            version: RATCHET_TREE_REFERENCE_VERSION,
            blob_sha256: blob.blob_sha256,
            blob_size: blob.blob_size,
            available_until,
            locators,
        };
        let probes = Self::build_probe_welcomes(&effects.publish, &probe_ref);
        self.session
            .seal_welcomes(&probes)
            .await
            .map(|sealed| sealed.into_iter().map(|s| s.message).collect())
            .unwrap_or_default()
    }

    /// Re-validate the final attached `RatchetTreeReference` against recipient
    /// inbox relay limits before publishing the Commit (`Codex` Round 1 #2).
    pub async fn validate_prepared_reference_invite_before_publish(
        &self,
        prepared: &PreparedSessionCommit,
        blob_sha256: &[u8; 32],
    ) -> AccountResult<Option<OversizedEvent>> {
        let Some(blob) = self.ratchet_tree_custody().outbound_blob(blob_sha256)? else {
            return Err(cgka_traits::EngineError::Other(
                "attached external ratchet_tree blob missing before publish".into(),
            )
            .into());
        };
        let available_until = self
            .wall_clock
            .now()
            .0
            .saturating_add(self.ratchet_tree_custody().policy().retention_secs);
        let actual_ref = blob
            .to_reference(available_until)
            .map_err(|err| cgka_traits::EngineError::Backend(err.to_owned()))?;
        let probes = Self::attach_reference_to_welcomes(&prepared.raw_welcomes, &actual_ref);
        let sealed: Vec<TransportMessage> = self
            .session
            .seal_welcomes(&probes)
            .await
            .map_err(EngineError::Peeler)?
            .into_iter()
            .map(|s| s.message)
            .collect();
        Ok(self
            .oversized_invite_with_welcomes(prepared, &sealed)
            .map(|(_, refusal)| refusal.oversized))
    }

    /// The oversized artifact when an invite's commit fits none of its group
    /// relays' known limits, or a Welcome fits none of its invitee's inbox
    /// relays'. A relay with no known limit fits; one the adapter would never
    /// send to does not count. A direct invite and a queued one the drain
    /// prepared are both judged here, before the commit is published, by the
    /// limits warmed before the command (mdk#3499).
    pub(super) fn oversized_invite_events(
        &self,
        commit: &TransportMessage,
        welcomes: &[TransportMessage],
    ) -> Option<InviteRefusal> {
        // A commit or Welcome without a route fails when it is published.
        let target = self.routing.publish_target(commit).ok()?;
        let limits = self.adapter.event_size_limits();
        // An event the adapter cannot measure is judged by its publish.
        let size_class = |message: &TransportMessage, target: &TransportPublishTarget| {
            limits.size_class_over(self.adapter.event_len(message)?, target)
        };
        if let Some(size_class) = size_class(commit, &target) {
            return Some(InviteRefusal::from(OversizedEvent {
                artifact: OversizedArtifact::Commit,
                size_class,
            }));
        }
        let oversized_welcomes: Vec<_> = welcomes
            .iter()
            .filter_map(|welcome| {
                let target = self.routing.publish_target(welcome).ok()?;
                let event_len = self.adapter.event_len(welcome)?;
                let content_len = self.adapter.event_content_len(welcome).unwrap_or(event_len);
                Some((
                    welcome.id.clone(),
                    limits.welcome_size_class_over(event_len, content_len, &target)?,
                ))
            })
            .collect();
        let (_, size_class) = oversized_welcomes.first()?.clone();
        Some(InviteRefusal {
            oversized: OversizedEvent {
                artifact: OversizedArtifact::Welcome,
                size_class,
            },
            oversized_welcomes: oversized_welcomes.into_iter().collect(),
        })
    }

    /// Warm the event limits a size check of `recipients`' Welcomes, and of
    /// the commit to `group_id` that adds them, reads (mdk#3499). Awaited
    /// before the command, so the check inside it waits on nothing. A failed
    /// lookup leaves its limit unknown, which admits the event.
    pub(super) async fn warm_size_check_limits(
        &self,
        group_id: Option<&GroupId>,
        recipients: &[MemberId],
    ) {
        let endpoints = size_check_endpoints(&self.routing, group_id, recipients);
        if !endpoints.is_empty() {
            self.adapter.warm_event_limits(&endpoints).await;
        }
    }

    pub(super) async fn prepare_welcome_size_check(
        &self,
        recipients: &[MemberId],
    ) -> PreparedWelcomeSizeCheck {
        self.warm_size_check_limits(None, recipients).await;
        PreparedWelcomeSizeCheck {
            pow_targets: welcome_pow::welcome_pow_targets_for(
                &self.adapter,
                &self.routing,
                recipients,
            ),
            sealer: Arc::clone(&self.session.sealer),
            limits: self.adapter.event_size_limits(),
        }
    }

    /// [`Self::warm_size_check_limits`] for an invite; no other intent is
    /// checked for size.
    async fn warm_invite_size_limits(&self, intent: &SendIntent) {
        if let SendIntent::Invite {
            group_id,
            key_packages,
            ..
        } = intent
        {
            self.warm_size_check_limits(Some(group_id), &key_package_recipients(key_packages))
                .await;
        }
    }

    /// Split a prepared send into its commit and its sealed Welcomes. Bind
    /// them only when the first commit fanout is stored. A Welcome that
    /// cannot be sealed rolls the commit back before any relay I/O.
    ///
    /// For `ExternalReference` commits, Welcomes remain unsealed (`StagedCommit`
    /// -> `ConfirmedCommit` on publish confirmation) because their 30-day
    /// `available_until` deadline cannot be fixed until Welcome release.
    async fn classify_prepared_session_send_with_mode(
        &mut self,
        mut effects: SessionEffects,
        ratchet_tree_mode: OutboundRatchetTreeMode,
    ) -> AccountResult<PreparedSessionSend> {
        if !effects.queued.is_empty() {
            return Ok(PreparedSessionSend::Queued(effects));
        }
        let pending = effects.publish.iter().find_map(|work| match work {
            PublishWork::GroupEvolution { pending, .. }
            | PublishWork::GroupCreated { pending, .. } => Some(*pending),
            _ => None,
        });
        let Some(pending) = pending else {
            return Err(cgka_traits::EngineError::Backend(
                "prepared send contained neither a pending MLS evolution nor a queued intent"
                    .into(),
            )
            .into());
        };
        let raw_welcomes = take_deferred_welcomes(&mut effects);
        let (welcomes, stored_raw_welcomes) =
            if ratchet_tree_mode == OutboundRatchetTreeMode::ExternalReference {
                self.note_sealing_commit(pending);
                (Vec::new(), raw_welcomes)
            } else {
                let sealed = match self.seal_commit_welcomes(pending, &raw_welcomes).await {
                    Ok(sealed) => sealed,
                    Err(error) => {
                        let commit = PreparedSessionCommit {
                            effects,
                            welcomes: Vec::new(),
                            raw_welcomes: Vec::new(),
                            pending,
                        };
                        self.rollback_prepared_session_commit_refused(commit, None)
                            .await?;
                        return Err(EngineError::Peeler(error).into());
                    }
                };
                let welcomes = sealed.iter().map(|seal| seal.message.clone()).collect();
                if !sealed.is_empty() {
                    let audited = self.note_prepared_seals(&sealed);
                    // A prepared commit can be superseded before its caller returns.
                    self.prepared_welcome_seals
                        .retain(|pending, _| self.session.pending_group_id(*pending).is_ok());
                    self.prepared_welcome_seals
                        .insert(pending, CommitWelcomeSeals { sealed, audited });
                }
                (welcomes, Vec::new())
            };
        Ok(PreparedSessionSend::Commit(PreparedSessionCommit {
            effects,
            welcomes,
            raw_welcomes: stored_raw_welcomes,
            pending,
        }))
    }

    /// Roll back a prepared commit before that commit has any transport side
    /// effect, then publish any independent work generated while buffered input
    /// is replayed against the restored group state.
    pub async fn rollback_prepared_session_commit(
        &mut self,
        prepared: PreparedSessionCommit,
    ) -> AccountResult<AccountDeviceEffects> {
        self.rollback_prepared_session_commit_refused(prepared, None)
            .await
    }

    /// [`Self::rollback_prepared_session_commit`], recording why a size
    /// `refusal` retired each Welcome right after the rollback, before any
    /// later work.
    async fn rollback_prepared_session_commit_refused(
        &mut self,
        prepared: PreparedSessionCommit,
        refusal: Option<InviteRefusal>,
    ) -> AccountResult<AccountDeviceEffects> {
        let (mut prepared_effects, welcomes, pending) = prepared.into_parts();
        let unretired = refusal
            .as_ref()
            .map(|_| self.unretired_welcomes(welcomes.iter().map(|welcome| welcome.id.clone())));
        prepared_effects.publish.retain(|work| {
            !matches!(work, PublishWork::GroupEvolution { pending: own, .. } | PublishWork::GroupCreated { pending: own, .. } if *own == pending)
        });

        let mut output = AccountDeviceEffects::default();
        let mut queue = VecDeque::new();
        output.absorb_session_effects(prepared_effects, &mut queue);

        let rollback = self.session.publish_failed(pending).await;
        self.finish_unstaged_rollback(pending, &rollback);
        let rollback_effects = rollback?;
        if let (Some(refusal), Some(unretired)) = (refusal, unretired) {
            let retired = self.retired_welcomes(unretired);
            self.record_v5_welcomes_refused(&retired, &refusal);
        }
        output
            .pending
            .push(PendingResolution::RolledBack { pending });
        output.absorb_session_effects(rollback_effects, &mut queue);
        self.publish_queue(&mut output, &mut queue, None).await?;
        self.reconcile_confirmed_own_leaf_rotations(&output.events);
        let superseded = self.reconcile_superseded_maintenance(&output.events)?;
        output.superseded_intents.extend(superseded);
        Ok(output)
    }

    async fn send_session_intent(
        &mut self,
        intent: SendIntent,
        context: AuditEventContext,
        origin: SendOrigin,
        ratchet_tree_mode: OutboundRatchetTreeMode,
    ) -> AccountResult<SessionEffects> {
        Ok(match origin {
            SendOrigin::Host => {
                self.session
                    .send_host_change_with_ratchet_tree_mode_and_audit_context(
                        intent,
                        ratchet_tree_mode,
                        context,
                    )
                    .await?
            }
            SendOrigin::Automatic => {
                self.session
                    .send_with_audit_context(intent, context)
                    .await?
            }
        })
    }

    /// Confirm an outbound intent's commit without waiting for Welcome fanout,
    /// or preserve its accepted-pending disposition when convergence queued it.
    ///
    /// Founding creates and existing-group invites persist exact Welcome bytes
    /// before this returns. The caller records those obligations, returns the
    /// canonical mutation, then drives [`Self::publish_welcome_messages_with_audit_context`].
    pub async fn send_confirming_commit_with_audit_context(
        &mut self,
        intent: SendIntent,
        context: AuditEventContext,
    ) -> AccountResult<(AccountDeviceEffects, Vec<TransportMessage>)> {
        let disposition_group = match &intent {
            SendIntent::AppMessage { group_id, .. } => Some(group_id.clone()),
            _ => None,
        };
        let prepared = self
            .confirm_commit_without_publish_from(
                intent,
                context.clone(),
                SendOrigin::Automatic,
                OutboundRatchetTreeMode::Inline,
                &[],
            )
            .await?;
        let (session_effects, welcomes) = match prepared {
            PreparedSessionSend::Commit(prepared) => {
                let (effects, welcomes, _pending) = prepared.into_parts();
                (effects, welcomes)
            }
            PreparedSessionSend::Queued(effects) => (effects, Vec::new()),
            PreparedSessionSend::Refused(output) => return Ok((*output, Vec::new())),
        };
        let mut output = self
            .publish_session_effects_with_audit_context(session_effects, Some(context))
            .await?;
        if let Some(group_id) = disposition_group
            && self.post_join_rotation_pending(&group_id)?
        {
            output.maintenance_disposition =
                SendMaintenanceDisposition::PostJoinRotationPendingRetryable;
        }
        Ok((output, welcomes))
    }

    pub async fn queue_app_message_with_audit_context(
        &mut self,
        group_id: GroupId,
        payload: Vec<u8>,
        only_to_members: Option<Vec<MemberId>>,
        context: AuditEventContext,
    ) -> AccountResult<AccountDeviceEffects> {
        let accept_started = Instant::now();
        let effects = self
            .session
            .queue_app_message_with_audit_context(
                group_id.clone(),
                payload,
                only_to_members,
                context.clone(),
            )
            .await?;
        self.publish_accepted(effects, Some(context), accept_started, Some(group_id))
            .await
    }

    async fn publish_accepted(
        &mut self,
        effects: SessionEffects,
        context: Option<AuditEventContext>,
        accept_started: Instant,
        disposition_group: Option<GroupId>,
    ) -> AccountResult<AccountDeviceEffects> {
        let local_accept_duration = accept_started.elapsed();
        let publish_started = Instant::now();
        let mut output = self
            .publish_session_effects_with_audit_context(effects, context)
            .await?;
        output.local_accept_duration =
            Some(local_accept_duration + output.local_accept_duration.unwrap_or_default());
        output.publish_duration = Some(publish_started.elapsed());
        if let Some(group_id) = disposition_group
            && self.post_join_rotation_pending(&group_id)?
        {
            output.maintenance_disposition =
                SendMaintenanceDisposition::PostJoinRotationPendingRetryable;
        }
        Ok(output)
    }

    fn post_join_rotation_pending(&self, group_id: &GroupId) -> AccountResult<bool> {
        Ok(self
            .session
            .maintenance_obligations_for_group(group_id)?
            .into_iter()
            .any(|obligation| {
                obligation.trigger == MaintenanceTrigger::PostJoin && obligation_open(&obligation)
            }))
    }

    /// Advance convergence while observing each durable accepted application
    /// publication before waiting for later publications in the same batch.
    ///
    /// The synchronous observer receives the live session at the completed
    /// engine boundary. It must not panic or perform network work. Its
    /// notification uses the same acceptance rule as `published_app_messages`;
    /// it does not change quorum, MLS confirmation, or acknowledge projection
    /// persistence. Observers should handle local failures without interrupting
    /// the remaining batch. Dropping this future removes its observer; durable
    /// fanouts remain available to the ordinary recovery path.
    pub async fn advance_convergence_with_publication_progress(
        &mut self,
        group_id: &GroupId,
        observe: PublicationProgressObserver,
    ) -> AccountResult<AccountDeviceEffects> {
        self.advance_convergence_with_publication_progress_and_yield(
            group_id,
            observe,
            std::future::pending(),
        )
        .await
    }

    /// As above, and yield relay waits as [`Self::yield_relay_waits_to`] does
    /// when the owner has foreground work.
    pub async fn advance_convergence_with_publication_progress_and_yield(
        &mut self,
        group_id: &GroupId,
        observe: PublicationProgressObserver,
        yield_requested: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> AccountResult<AccountDeviceEffects> {
        let _pass = self.begin_publication_pass(observe, yield_requested);
        self.advance_convergence(group_id).await
    }

    /// Yield only dispensable relay waits, until the returned guard drops, once
    /// `yield_requested` resolves, which it does when a send waits for this
    /// runtime's owner. The signal is latched for this pass. Dispensable are the
    /// waits of secondary retries, and those of a message that gives way
    /// ([`OutboundFanout::gives_way`]), also below its quorum. Other below-quorum
    /// publications and pending MLS confirmation remain mandatory; cancelled
    /// attempts retain exact bytes and conservative exposure evidence through the
    /// ordinary durable retry path.
    pub fn yield_relay_waits_to(
        &self,
        yield_requested: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> PublicationProgressGuard {
        self.begin_publication_pass(Arc::new(|_, _| {}), yield_requested)
    }

    fn begin_publication_pass(
        &self,
        observe: PublicationProgressObserver,
        yield_requested: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> PublicationProgressGuard {
        let slot = self.publication_progress.clone();
        let previous = slot
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .replace(PublicationProgress {
                observe,
                relay_wait_yield: yield_requested.boxed().shared(),
            });
        PublicationProgressGuard { slot, previous }
    }

    pub async fn advance_convergence(
        &mut self,
        group_id: &GroupId,
    ) -> AccountResult<AccountDeviceEffects> {
        // A deferred-open session intentionally hides this group's durable
        // fanouts until full hydration restores its pending lifecycle. Hydrate
        // before the targeted lookup so this same scheduled pass can resume
        // those exact frozen bytes instead of waiting for another wake.
        let _ = self.session.ensure_group_hydrated(group_id)?;
        // A queued invite this pass drains is checked for size.
        let invitees = self.session.queued_invitees(group_id)?;
        self.warm_size_check_limits(Some(group_id), &invitees).await;
        // Retry the group's already-frozen transport events before producing
        // any newer convergence work. This preserves send order and ensures a
        // scheduled outbound wake actually drives the exact retained bytes.
        let (mut output, blocked_groups) = self
            .resume_outbound_fanouts_for_group(Some(group_id))
            .await?;
        // Keep exact-event retries in their original order, but do not make
        // engine-queued sends wait for secondary replication after quorum and
        // MLS confirmation. Foreground sends already use that same boundary.
        // Inspect the remaining durable state, including newer fanouts skipped
        // behind the oldest retry, so an unresolved publication stays a barrier.
        let queued_intents_blocked = (blocked_groups.contains(group_id)
            && self.queued_outbound_intents_blocked_by_fanouts(group_id)?)
            || self
                .queued_ratchet_tree_upload_retry_delay_ms(group_id)?
                .is_some();
        // Required publication barriers must not prevent inbound convergence
        // from settling, even while the corresponding relay is unavailable.
        let effects = if queued_intents_blocked {
            self.session.advance_convergence_inputs(group_id).await?
        } else {
            self.session.advance_convergence(group_id).await?
        };
        output.extend(self.publish_session_effects(effects).await?);
        Ok(output)
    }

    /// Drain any session effects queued by the engine without an inbound
    /// transport delivery (e.g. `GroupHydrationQuarantined` queued during
    /// `open()` hydration, or `GroupHydrationRecovered` queued by a successful
    /// `retry_hydrate_quarantined_group`). Without this, those events only
    /// reach app/runtime subscribers when an unrelated relay delivery happens
    /// to trigger a drain (mdk#426). Publishes any incidental transport
    /// work the same way `ingest_delivery` does.
    pub async fn drain(&mut self) -> AccountResult<AccountDeviceEffects> {
        let mut output = self.drain_without_fanout_resume().await?;
        let resumed = self.resume_outbound_fanouts().await?;
        output.extend(resumed);
        Ok(output)
    }

    /// [`Self::drain`] without resuming retained outbound fanouts, for a
    /// caller with no live transport yet. Startup hydration drains after
    /// every batch; resuming there re-drove every outstanding fanout per
    /// batch and held live transport behind them (mdk#3367). The caller's
    /// first full drain after transport activation resumes them once.
    pub async fn drain_without_fanout_resume(&mut self) -> AccountResult<AccountDeviceEffects> {
        let effects = self.session.drain();
        self.publish_session_effects(effects).await
    }

    /// Ingest a borrowed delivery through the ordinary engine and publication path.
    /// Its transport owner retains the frame until the operation is acknowledged.
    /// Recovery controls also drain independently authorized native work restored
    /// by hydration, even when the control itself is ignored.
    pub async fn ingest_delivery(
        &mut self,
        delivery: &TransportDelivery,
    ) -> AccountResult<AccountIngestEffects> {
        self.ingest_delivery_with_observer(delivery, |_, _, _| {})
            .await
    }

    /// Observe completed phase timings without changing ingest/publication ordering.
    /// Cancellation does not emit a completed phase; callers own whole-operation tracking.
    /// The delivery and its wire payload remain borrowed through every phase.
    pub async fn ingest_delivery_with_observer(
        &mut self,
        delivery: &TransportDelivery,
        mut observe: impl FnMut(AccountIngestPhase, Duration, bool) + Send,
    ) -> AccountResult<AccountIngestEffects> {
        if delivery.account_id != self.session.self_id() {
            return Err(AccountError::WrongAccountDelivery);
        }
        let started = Instant::now();
        let ingested = match self.session.ingest_delivery(delivery).await {
            Ok(IngestEffects {
                outcome: IngestOutcome::GroupRecovery { recovery },
                ..
            }) => {
                let ingested = self
                    .ingest_group_recovery(&delivery.message, &recovery)
                    .await;
                observe(
                    AccountIngestPhase::Engine,
                    started.elapsed(),
                    ingested.is_ok(),
                );
                let accepted = ingested?;
                let mut ingested = AccountIngestEffects {
                    // Preserve the authenticated classification for consumers;
                    // accepting a recovery control is not accepting a Welcome.
                    outcome: IngestOutcome::GroupRecovery { recovery },
                    left_object_unpersisted: !accepted,
                    effects: AccountDeviceEffects::default(),
                    deferred_ratchet_tree_welcome: None,
                };
                let restored = self.session.drain();
                if !restored.is_empty() {
                    let started = Instant::now();
                    let published = self.publish_session_effects(restored).await;
                    observe(
                        AccountIngestPhase::EffectPublication,
                        started.elapsed(),
                        published.is_ok(),
                    );
                    // The control contributes no native effects. Move the
                    // restored batch whole, including its fanout summaries.
                    ingested.effects = published?;
                }
                return Ok(ingested);
            }
            ingested => ingested,
        };
        observe(
            AccountIngestPhase::Engine,
            started.elapsed(),
            ingested.is_ok(),
        );
        let IngestEffects {
            outcome,
            left_object_unpersisted,
            effects,
            valid_proposal_groups,
            deferred_ratchet_tree_welcome,
        } = ingested?;
        let started = Instant::now();
        let published = self.publish_session_effects(effects).await;
        observe(
            AccountIngestPhase::EffectPublication,
            started.elapsed(),
            published.is_ok(),
        );
        let mut effects = published?;
        if matches!(
            outcome,
            IngestOutcome::Ignored {
                category: cgka_traits::ingest::InputRejectionCategory::OwnEcho
            }
        ) {
            effects.extend(self.acknowledge_own_echo(delivery).await?);
        }
        // Publication reconciles epoch changes, including its deferred retries.
        let mut noted = HashSet::new();
        for group_id in &valid_proposal_groups {
            if noted.insert(group_id) {
                self.note_valid_state_bearing_input(group_id)?;
            }
        }
        Ok(AccountIngestEffects {
            outcome,
            left_object_unpersisted,
            effects,
            deferred_ratchet_tree_welcome,
        })
    }

    pub async fn publish_session_effects(
        &mut self,
        effects: SessionEffects,
    ) -> AccountResult<AccountDeviceEffects> {
        self.publish_session_effects_with_audit_context(effects, None)
            .await
    }

    async fn publish_session_effects_with_audit_context(
        &mut self,
        effects: SessionEffects,
        context: Option<AuditEventContext>,
    ) -> AccountResult<AccountDeviceEffects> {
        let mut output = AccountDeviceEffects::default();
        let mut queue = VecDeque::new();
        output.absorb_session_effects(effects, &mut queue);
        self.publish_queue(&mut output, &mut queue, context).await?;
        self.reconcile_confirmed_own_leaf_rotations(&output.events);
        self.note_reinit_events(&output.events);
        let superseded = self.reconcile_superseded_maintenance(&output.events)?;
        output.superseded_intents.extend(superseded);
        Ok(output)
    }

    pub(super) async fn publish_queue(
        &mut self,
        output: &mut AccountDeviceEffects,
        queue: &mut VecDeque<PublishWork>,
        context: Option<AuditEventContext>,
    ) -> AccountResult<()> {
        // Reconcile cancelled native work before consuming a restored batch.
        self.session.refresh_welcome_holds();
        while let Some(work) = queue.pop_front() {
            match work {
                PublishWork::ApplicationMessage {
                    msg,
                    queued_intent,
                    group_id,
                    app_event_id,
                    source_epoch,
                    retention,
                    authority,
                    gives_way,
                } => {
                    let status = Box::pin(self.publish_one(
                        msg,
                        None,
                        Some(OutboundApplicationMessage {
                            group_id,
                            app_event_id,
                            source_epoch,
                            retention,
                            authority,
                            gives_way,
                        }),
                        output,
                        queue,
                        context.clone(),
                    ))
                    .await?;
                    self.rearm_unstaged_queued_intent(queued_intent, status);
                }
                PublishWork::Proposal { msg, queued_intent } => {
                    let status =
                        Box::pin(self.publish_one(msg, None, None, output, queue, context.clone()))
                            .await?;
                    self.rearm_unstaged_queued_intent(queued_intent, status);
                }
                PublishWork::GroupCreated { welcomes, pending } => {
                    Box::pin(self.publish_group_created(
                        welcomes,
                        pending,
                        output,
                        queue,
                        context.clone(),
                    ))
                    .await?;
                }
                PublishWork::FoundingGroupCreated { welcomes } => {
                    self.publish_founding_group_created(welcomes, output, context.clone())
                        .await?;
                }
                PublishWork::AutoPublish {
                    msg,
                    pending,
                    welcomes,
                } if welcomes.is_empty() => {
                    self.publish_pending(msg, pending, output, queue, context.clone())
                        .await?;
                }
                PublishWork::GroupEvolution {
                    msg,
                    welcomes,
                    pending,
                }
                | PublishWork::AutoPublish {
                    msg,
                    welcomes,
                    pending,
                } => {
                    Box::pin(self.publish_group_evolution(
                        msg,
                        welcomes,
                        pending,
                        output,
                        queue,
                        context.clone(),
                    ))
                    .await?;
                }
            }
        }
        Ok(())
    }
}

/// A founding create's Welcomes judged against the relays their publish
/// would reach: each by the inbox target the routing policy resolves for its
/// recipient, and the adapter's endpoint rule and cached limits for that
/// target (mdk#2334, mdk#3499).
pub(super) struct PreparedWelcomeSizeCheck {
    limits: Arc<dyn cgka_traits::EventSizeLimits>,
    sealer: Arc<dyn InboxSealer>,
    pub(super) pow_targets: std::collections::HashMap<MemberId, u8>,
}

impl PreparedWelcomeSizeCheck {
    pub(super) fn sizes<'a, R>(&'a self, routing: &'a R) -> WelcomeSizes<'a, R> {
        WelcomeSizes {
            check: self,
            routing,
        }
    }
}

pub(super) struct WelcomeSizes<'a, R> {
    check: &'a PreparedWelcomeSizeCheck,
    routing: &'a R,
}

impl<R: TransportRoutingPolicy> WelcomeSizeCheck for WelcomeSizes<'_, R> {
    fn oversized_welcome(
        &self,
        welcomes: &[OutboundWelcome],
    ) -> Option<cgka_traits::EventSizeClass> {
        welcomes.iter().find_map(|welcome| {
            // A Welcome without a route fails when it is published.
            let target = self.routing.inbox_target(&welcome.recipient).ok()?;
            let pow = self
                .check
                .pow_targets
                .get(&welcome.recipient)
                .copied()
                .unwrap_or(0);
            self.check.limits.welcome_size_class_over(
                self.check.sealer.sealed_welcome_len_with_pow(welcome, pow),
                self.check.sealer.sealed_welcome_content_len(welcome),
                &target,
            )
        })
    }
}

pub(super) fn log_refused_welcome_bind(error: &SessionError) {
    tracing::warn!(
        target: TRACE_TARGET,
        method = "log_refused_welcome_bind",
        error_kind = error.as_engine_error().privacy_safe_kind(),
        "refused invite Welcome could not be bound for audit"
    );
}

fn refused_before_publishing(
    message_id: cgka_traits::MessageId,
    oversized: OversizedEvent,
) -> PublishFailure {
    tracing::debug!(
        target: TRACE_TARGET,
        method = "refused_before_publishing",
        artifact = oversized.artifact.as_str(),
        size_class = oversized.size_class.as_str(),
        "invite fits none of its relays' known limits; rolled back unsent"
    );
    PublishFailure {
        message_id,
        reason: TransportEndpointFailure::OVER_KNOWN_LIMIT_REASON.to_owned(),
        oversized: Some(oversized),
        no_usable_relay: false,
    }
}

/// Pull caller-owned Welcome payloads off publish work so the commit/create can confirm
/// without waiting for recipient delivery. Empty Welcome vectors remain on the
/// original work items so later publish still confirms the commit. Automatic
/// work retains its Welcomes until its own commit is acknowledged.
fn take_deferred_welcomes(effects: &mut SessionEffects) -> Vec<OutboundWelcome> {
    let mut welcomes = Vec::new();
    for work in &mut effects.publish {
        match work {
            PublishWork::GroupEvolution {
                welcomes: items, ..
            }
            | PublishWork::GroupCreated {
                welcomes: items, ..
            } => {
                welcomes.append(items);
            }
            _ => {}
        }
    }
    welcomes
}

pub(super) fn supports_deferred_commit_publish(intent: &SendIntent) -> bool {
    matches!(
        intent,
        SendIntent::Invite { .. }
            | SendIntent::RecoverMembers { .. }
            | SendIntent::RemoveMembers { .. }
            | SendIntent::AddOwnAccountDevices { .. }
            | SendIntent::RemoveOwnAccountDevices { .. }
            | SendIntent::SelfUpdate { .. }
            | SendIntent::UpdateAppComponents { .. }
            | SendIntent::ReplaceDeviceEntry { .. }
            | SendIntent::ReplaceAccountEntry { .. }
            | SendIntent::UpdateGroupData { .. }
            | SendIntent::EnableDisbanding { .. }
            | SendIntent::EnableAccountDevices { .. }
            | SendIntent::LinkDevice { .. }
            | SendIntent::UnlinkDevice { .. }
            | SendIntent::RecordRemovedSlot { .. }
            | SendIntent::ImportDeviceGroupRejections { .. }
            | SendIntent::MarkDeviceGroupMoved { .. }
    )
}

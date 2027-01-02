//! Unified out-of-band ratchet-tree delivery coordinator (`0xF2E1`).
//!
//! All five Welcome producers route through this module:
//! 1. Founding `create_group` (`prepare_and_upload_founding_create_reference`)
//! 2. Direct & invite-plan `SendIntent::Invite` (`upload_and_validate_staged_reference_invite`)
//! 3. Engine-drained `queued_outbound_intents` (`SendIntent::Invite` and
//!    `SendIntent::AddOwnAccountDevices`)
//!    (`maybe_upgrade_drained_queued_intent_to_external`)
//! 4. `ReInit` Phase 2 (`complete_reinit_phase2_with_ratchet_tree_delivery`)
//! 5. `SendIntent::AddOwnAccountDevices`
//!    (`send_add_own_account_devices_with_ratchet_tree_delivery`)
//!
//! Policy A: whenever a sealed inline Welcome exceeds
//! [`AccountDeviceRuntime::ratchet_tree_inline_threshold_bytes`] (64 KiB by
//! default) or exceeds every eligible target relay's known NIP-11 event/content
//! limit, and all recipients support `0xF2E1` with an upload endpoint available,
//! MDK delivers the ratchet tree out-of-band via [`RatchetTreeBlobUploader`].
//! If uploading fails across all endpoints, MDK rolls back and falls back to
//! inline delivery **only** when every eligible target relay explicitly
//! advertises room for the inline Welcome.

use std::collections::{HashSet, VecDeque};
use std::sync::Arc;

use cgka_engine::reinit::reinit_tombstone_encrypted_media_v2_blossom_endpoints;
use cgka_traits::OutboundIntentStorage as _;
use cgka_traits::app_components::{
    BLOSSOM_LOCATOR_KIND_V1, GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID,
    GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID, decode_encrypted_media_policy_v1,
    decode_encrypted_media_policy_v2,
};
use cgka_traits::engine::{CreateGroupOptions, CreateGroupRequest, SendIntent, SendResult};
use cgka_traits::group::ProtocolProfile;
use cgka_traits::ratchet_tree_reference::{
    OutboundRatchetTreeBlob, OutboundRatchetTreeMode, RATCHET_TREE_MAX_UPLOAD_ENDPOINTS,
    RATCHET_TREE_REFERENCE_VERSION, RatchetTreeBlobUploader, RatchetTreeLocator,
    RatchetTreeReference,
};
use cgka_traits::{
    EngineError, GroupId, MemberId, MessageId, OutboundWelcome, OversizedArtifact, PendingStateRef,
    TransportAdapter, TransportMessage, TransportPublishTarget, WelcomeMetadata,
};
use marmot_forensics::AuditEventContext;

use super::welcome_pow::welcome_pow_targets_for;
use super::{
    AccountDeviceEffects, AccountDeviceRuntime, AccountError, AccountResult, InviteRefusal,
    OversizedEvent, PendingResolution, PreparedSessionCommit, PreparedSessionSend, PublishWork,
    QueuedSealRefusal, TRACE_TARGET,
};

struct DrainedQueuedRestage<'a> {
    group_id: &'a GroupId,
    intent_id: &'a MessageId,
    pending: PendingStateRef,
    endpoints: &'a [String],
    probe_recipients: Option<&'a [MemberId]>,
    inline_explicitly_admitted: bool,
}
use crate::key_package::KeyPackagePublisher;
use crate::routing::TransportRoutingPolicy;
use crate::session::SessionPreparedFoundingCreate;

/// Result of evaluating inline Welcomes against Policy A (64 KiB cap) and
/// cached NIP-11 relay limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InlineWelcomeDecision {
    /// Largest sealed Welcome event size (including PoW overhead) in bytes.
    pub max_sealed_len: usize,
    /// True when `max_sealed_len` exceeds the runtime's inline threshold
    /// (64 KiB by default).
    pub exceeds_threshold: bool,
    /// True when no eligible inbox relay's known limit rejects every target.
    pub inline_fits_known_relays: bool,
    /// True ONLY when every Welcome has a route and every eligible inbox relay
    /// explicitly advertises room for both its event length and content length
    /// (unknown relays return `false`).
    pub inline_explicitly_admitted: bool,
}

impl InlineWelcomeDecision {
    /// Whether this send should use out-of-band ratchet-tree delivery (`0xF2E1`)
    /// when recipients support it and an upload endpoint is available.
    #[must_use]
    pub const fn needs_external_tree(self) -> bool {
        self.exceeds_threshold || !self.inline_fits_known_relays
    }
}

/// Maximum consecutive Blossom upload failures for a single drained queued
/// intent (`Invite` / `AddOwnAccountDevices`) before retiring it with
/// `GroupEvent::QueuedIntentRefused` (`reason = "ratchet_tree_blob_upload_failed"`).
pub const QUEUED_RATCHET_TREE_UPLOAD_MAX_ATTEMPTS: u32 = 5;
const QUEUED_RATCHET_TREE_UPLOAD_BASE_BACKOFF_MS: u64 = 5_000;
const QUEUED_RATCHET_TREE_UPLOAD_MAX_BACKOFF_MS: u64 = 60_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct QueuedRatchetTreeUploadBackoff {
    pub(super) group_id: GroupId,
    pub(super) attempts: u32,
    pub(super) next_retry_at_ms: u64,
}

fn queued_ratchet_tree_upload_backoff_ms(attempts: u32, intent_id: &MessageId) -> u64 {
    let shift = attempts.saturating_sub(1).min(4);
    let base = QUEUED_RATCHET_TREE_UPLOAD_BASE_BACKOFF_MS
        .saturating_mul(1u64 << shift)
        .min(QUEUED_RATCHET_TREE_UPLOAD_MAX_BACKOFF_MS);
    let seed = intent_id.as_slice().iter().fold(0u64, |acc, &byte| {
        acc.wrapping_mul(31).wrapping_add(u64::from(byte))
    });
    let jitter_span = (base / 4).max(1);
    base.saturating_add(seed % jitter_span)
}

pub(super) enum DrainedQueuedInviteAction {
    Continue {
        commit: TransportMessage,
        welcomes: Vec<OutboundWelcome>,
        pending: PendingStateRef,
    },
    Handled,
}

fn push_unique_allowed_endpoint(
    uploader: &dyn RatchetTreeBlobUploader,
    out: &mut Vec<String>,
    seen: &mut HashSet<String>,
    raw: &str,
) {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() || out.len() >= RATCHET_TREE_MAX_UPLOAD_ENDPOINTS {
        return;
    }
    if !uploader.upload_endpoint_allowed(trimmed)
        || RatchetTreeLocator::canonical_blossom_v1(trimmed, &[0; 32]).is_err()
    {
        return;
    }
    if seen.insert(trimmed.to_owned()) {
        out.push(trimmed.to_owned());
    }
}

fn push_blossom_endpoints_from_policy<'a>(
    uploader: &dyn RatchetTreeBlobUploader,
    allowed_locator_kinds: &[String],
    default_endpoints: impl Iterator<Item = (&'a str, &'a str)>,
    out: &mut Vec<String>,
    seen: &mut HashSet<String>,
) {
    let allows_blossom = allowed_locator_kinds.is_empty()
        || allowed_locator_kinds
            .iter()
            .any(|kind| kind == BLOSSOM_LOCATOR_KIND_V1);
    if !allows_blossom {
        return;
    }
    for (locator_kind, base_url) in default_endpoints {
        if locator_kind == BLOSSOM_LOCATOR_KIND_V1 {
            push_unique_allowed_endpoint(uploader, out, seen, base_url);
        }
    }
}

pub(crate) fn split_reinit_upload_endpoints(
    predecessor_endpoints: Vec<String>,
    deployment_endpoints: Vec<String>,
) -> (Vec<String>, Vec<String>) {
    if predecessor_endpoints.is_empty() {
        return (deployment_endpoints, Vec::new());
    }
    let tried: HashSet<&str> = predecessor_endpoints.iter().map(String::as_str).collect();
    let fallback: Vec<String> = deployment_endpoints
        .into_iter()
        .filter(|ep| !tried.contains(ep.as_str()))
        .collect();
    (predecessor_endpoints, fallback)
}

impl<A, R, K> AccountDeviceRuntime<A, R, K>
where
    A: TransportAdapter,
    R: TransportRoutingPolicy,
    K: KeyPackagePublisher,
{
    /// Inject or replace the host's out-of-band ratchet-tree blob uploader
    /// (`0xF2E1`).
    pub fn set_ratchet_tree_uploader(
        &mut self,
        uploader: Option<Arc<dyn RatchetTreeBlobUploader>>,
    ) {
        self.ratchet_tree_uploader = uploader;
    }

    /// Builder form of [`Self::set_ratchet_tree_uploader`].
    #[must_use]
    pub fn with_ratchet_tree_uploader(
        mut self,
        uploader: Arc<dyn RatchetTreeBlobUploader>,
    ) -> Self {
        self.ratchet_tree_uploader = Some(uploader);
        self
    }

    /// Override the inline-Welcome size threshold (defaults to
    /// [`cgka_traits::RATCHET_TREE_INLINE_THRESHOLD_BYTES`] = 64 KiB).
    pub fn set_ratchet_tree_inline_threshold_bytes(&mut self, bytes: usize) {
        self.ratchet_tree_inline_threshold_bytes = bytes;
    }

    /// Active inline-Welcome size threshold in bytes (64 KiB by default).
    #[must_use]
    pub fn ratchet_tree_inline_threshold_bytes(&self) -> usize {
        self.ratchet_tree_inline_threshold_bytes
    }

    /// Whether the configured uploader has at least one canonical deployment
    /// upload endpoint, guaranteeing every group has a Blossom upload target
    /// (used by automatic `ReInit` Phase 1 readiness checks, `mdk#4199`).
    #[must_use]
    pub fn has_deployment_ratchet_tree_upload_endpoints(&self) -> bool {
        !self.deployment_ratchet_tree_upload_endpoints().is_empty()
    }

    pub(super) fn note_ratchet_tree_custody_changed(&self) {
        if let Some(uploader) = &self.ratchet_tree_uploader {
            uploader.note_custody_changed();
        }
    }

    fn deployment_ratchet_tree_upload_endpoints(&self) -> Vec<String> {
        let Some(uploader) = &self.ratchet_tree_uploader else {
            return Vec::new();
        };
        let mut endpoints = Vec::with_capacity(RATCHET_TREE_MAX_UPLOAD_ENDPOINTS);
        let mut seen = HashSet::new();
        for raw in uploader.deployment_upload_endpoints() {
            push_unique_allowed_endpoint(uploader.as_ref(), &mut endpoints, &mut seen, &raw);
        }
        endpoints
    }

    fn tombstone_ratchet_tree_upload_endpoints(
        &self,
        tombstone: &cgka_traits::ReInitTombstone,
    ) -> Vec<String> {
        let Some(uploader) = &self.ratchet_tree_uploader else {
            return Vec::new();
        };
        let mut endpoints = Vec::with_capacity(RATCHET_TREE_MAX_UPLOAD_ENDPOINTS);
        let mut seen = HashSet::new();
        for base_url in reinit_tombstone_encrypted_media_v2_blossom_endpoints(tombstone) {
            push_unique_allowed_endpoint(uploader.as_ref(), &mut endpoints, &mut seen, &base_url);
        }
        endpoints
    }

    /// Resolve up to two canonical Blossom upload endpoints for an outbound
    /// ratchet-tree blob: group `encrypted-media.v2` `default_blob_endpoints`
    /// (`blossom-v1`) if present and usable (reading from the settled
    /// `ReInitTombstone` for terminal `ReInit` predecessors), otherwise the
    /// uploader's deployment endpoints (`R5`, `mdk#4432`).
    pub fn ratchet_tree_upload_endpoints(&self, group_id: Option<&GroupId>) -> Vec<String> {
        let Some(uploader) = &self.ratchet_tree_uploader else {
            return Vec::new();
        };
        let mut endpoints = Vec::with_capacity(RATCHET_TREE_MAX_UPLOAD_ENDPOINTS);
        let mut seen = HashSet::new();

        if let Some(group_id) = group_id
            && let Ok(group) = self.session.group_record(group_id)
        {
            if let Some(tombstone) = group.reinitialized.as_ref() {
                endpoints = self.tombstone_ratchet_tree_upload_endpoints(tombstone);
            } else if group.protocol_profile == ProtocolProfile::Legacy {
                if let Ok(components) = self
                    .session
                    .app_components(group_id, &[GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID])
                    && let Some(Some(data)) = components.into_iter().next()
                    && let Ok(policy) = decode_encrypted_media_policy_v1(&data)
                {
                    push_blossom_endpoints_from_policy(
                        uploader.as_ref(),
                        &policy.allowed_locator_kinds,
                        policy
                            .default_blob_endpoints
                            .iter()
                            .map(|ep| (ep.locator_kind.as_str(), ep.base_url.as_str())),
                        &mut endpoints,
                        &mut seen,
                    );
                }
            } else if let Ok(components) = self
                .session
                .app_components(group_id, &[GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID])
                && let Some(Some(data)) = components.into_iter().next()
                && let Ok(policy) = decode_encrypted_media_policy_v2(&data)
            {
                push_blossom_endpoints_from_policy(
                    uploader.as_ref(),
                    &policy.allowed_locator_kinds,
                    policy
                        .default_blob_endpoints
                        .iter()
                        .map(|ep| (ep.locator_kind.as_str(), ep.base_url.as_str())),
                    &mut endpoints,
                    &mut seen,
                );
            }
        }

        if endpoints.is_empty() {
            endpoints = self.deployment_ratchet_tree_upload_endpoints();
        }
        endpoints
    }

    /// Primary (predecessor tombstone) and fallback (deployment) Blossom upload
    /// endpoint tiers for `ReInit` Phase 2 (`mdk#4432`).
    pub fn reinit_ratchet_tree_upload_endpoints(
        &self,
        old_group_id: &GroupId,
    ) -> (Vec<String>, Vec<String>) {
        let predecessor = self
            .session
            .group_record(old_group_id)
            .ok()
            .and_then(|group| group.reinitialized)
            .map(|tombstone| self.tombstone_ratchet_tree_upload_endpoints(&tombstone))
            .unwrap_or_default();
        let deployment = self.deployment_ratchet_tree_upload_endpoints();
        split_reinit_upload_endpoints(predecessor, deployment)
    }

    /// Evaluate `inline_welcomes` against Policy A (64 KiB threshold) and
    /// cached NIP-11 relay limits.
    pub async fn evaluate_inline_welcomes(
        &self,
        recipients: &[MemberId],
        inline_welcomes: &[OutboundWelcome],
    ) -> InlineWelcomeDecision {
        // Warm recipient relay limits before reading PoW targets so
        // `max_sealed_len`, `inline_fits_known_relays`, and
        // `inline_explicitly_admitted` see a consistent cache on cold paths.
        self.warm_size_check_limits_for_group_and_recipients(None, recipients)
            .await;
        let pow_targets = welcome_pow_targets_for(&self.adapter, &self.routing, recipients);
        let max_sealed_len = inline_welcomes
            .iter()
            .map(|welcome| {
                let pow = pow_targets.get(&welcome.recipient).copied().unwrap_or(0);
                self.session.sealed_welcome_len_with_pow(welcome, pow)
            })
            .max()
            .unwrap_or(0);
        let inline_fits_known_relays = self
            .welcome_oversized_for_relays(recipients, inline_welcomes)
            .await
            .is_none();
        let limits = self.adapter.event_size_limits();
        let inline_explicitly_admitted = !inline_welcomes.is_empty()
            && inline_welcomes.iter().all(|welcome| {
                let Ok(target) = self.routing.inbox_target(&welcome.recipient) else {
                    return false;
                };
                let pow = pow_targets.get(&welcome.recipient).copied().unwrap_or(0);
                let event_len = self.session.sealed_welcome_len_with_pow(welcome, pow);
                let content_len = self.session.sealer.sealed_welcome_content_len(welcome);
                limits.welcome_inline_explicitly_admitted(event_len, content_len, &target)
            });
        InlineWelcomeDecision {
            max_sealed_len,
            exceeds_threshold: max_sealed_len > self.ratchet_tree_inline_threshold_bytes,
            inline_fits_known_relays,
            inline_explicitly_admitted,
        }
    }

    /// Upload `blob` to up to [`RATCHET_TREE_MAX_UPLOAD_ENDPOINTS`] canonical
    /// `endpoints`, persisting each attempted locator before issuing the upload
    /// so failed uploads remain cleanable by custody maintenance (`R5`).
    pub async fn upload_ratchet_tree_blob_to_endpoints(
        &mut self,
        endpoints: &[String],
        blob: &OutboundRatchetTreeBlob,
    ) -> AccountResult<Vec<RatchetTreeLocator>> {
        let Some(uploader) = self.ratchet_tree_uploader.as_ref().map(Arc::clone) else {
            return Err(AccountError::RatchetTreeBlobUploadFailed);
        };
        if endpoints.is_empty() {
            return Err(AccountError::RatchetTreeBlobUploadFailed);
        }
        let mut locators = Vec::new();
        for (server, canonical) in endpoints
            .iter()
            .take(RATCHET_TREE_MAX_UPLOAD_ENDPOINTS)
            .filter_map(|server| {
                RatchetTreeLocator::canonical_blossom_v1(server, &blob.blob_sha256)
                    .ok()
                    .map(|loc| (server, loc))
            })
        {
            self.session
                .ratchet_tree_custody()
                .record_attempted_locators(&blob.blob_sha256, std::slice::from_ref(&canonical))?;
            match uploader
                .upload_blob(
                    server,
                    &blob.ciphertext,
                    &blob.blob_sha256,
                    &blob.upload_secret_key,
                )
                .await
            {
                Ok(locator) => {
                    if !locators.contains(&locator) {
                        locators.push(locator);
                    }
                }
                Err(error) => {
                    tracing::warn!(
                        target: TRACE_TARGET,
                        method = "upload_ratchet_tree_blob_to_endpoints",
                        error_kind = error.privacy_safe_kind,
                        "external store rejected or failed ratchet_tree upload"
                    );
                }
            }
        }
        if locators.is_empty() {
            Err(AccountError::RatchetTreeBlobUploadFailed)
        } else {
            Ok(locators)
        }
    }

    /// Build probed reference Welcomes carrying candidate locators for
    /// pre-upload relay size validation.
    fn probed_reference_welcomes(
        &self,
        welcomes: &[OutboundWelcome],
        blob: &OutboundRatchetTreeBlob,
        endpoints: &[String],
    ) -> Option<Vec<OutboundWelcome>> {
        let candidate_locators =
            RatchetTreeLocator::canonical_blossom_v1_list(endpoints, &blob.blob_sha256);
        if candidate_locators.is_empty() {
            return None;
        }
        let probe_until = self
            .wall_clock_now()
            .0
            .saturating_add(self.ratchet_tree_custody().policy().retention_secs);
        let probe_ref = RatchetTreeReference {
            version: RATCHET_TREE_REFERENCE_VERSION,
            blob_sha256: blob.blob_sha256,
            blob_size: blob.blob_size,
            available_until: probe_until,
            locators: candidate_locators,
        };
        Some(
            welcomes
                .iter()
                .cloned()
                .map(|mut welcome| {
                    welcome
                        .metadata
                        .get_or_insert_with(|| WelcomeMetadata {
                            key_package_event_id: MessageId::new(Vec::new()),
                            key_package_ref: None,
                            relays: Vec::new(),
                            ratchet_tree_reference: None,
                            pq_wrap: None,
                        })
                        .ratchet_tree_reference = Some(probe_ref.clone());
                    welcome
                })
                .collect(),
        )
    }

    /// Producer 1 helper: stage a founding `create_group` with an external
    /// ratchet tree, validate candidate probe Welcomes against inbox relay
    /// limits, upload the blob, and attach its locators. Aborts and notifies
    /// custody on any failure.
    pub async fn prepare_and_upload_founding_create_reference(
        &mut self,
        request: CreateGroupRequest,
        options: CreateGroupOptions,
        recipients: &[MemberId],
        endpoints: &[String],
    ) -> AccountResult<SessionPreparedFoundingCreate> {
        let prepared = self.prepare_founding_create_reference(request, options)?;
        let blob_sha256 = *prepared.blob_sha256();
        let Some(blob) = self.ratchet_tree_custody().outbound_blob(&blob_sha256)? else {
            let _ = self.abort_prepared_founding_create(prepared, "missing_blob");
            self.note_ratchet_tree_custody_changed();
            return Err(EngineError::Backend(
                "prepared founding external create missing outbound ratchet_tree blob".into(),
            )
            .into());
        };
        if let Some(probed) = self.probed_reference_welcomes(prepared.welcomes(), &blob, endpoints)
            && let Some(size_class) = self.welcome_oversized_for_relays(recipients, &probed).await
        {
            let _ =
                self.abort_prepared_founding_create(prepared, "welcome_oversized_before_upload");
            self.note_ratchet_tree_custody_changed();
            return Err(EngineError::EventTooLarge {
                artifact: OversizedArtifact::Welcome,
                size_class,
            }
            .into());
        }
        let locators = match self
            .upload_ratchet_tree_blob_to_endpoints(endpoints, &blob)
            .await
        {
            Ok(locators) => locators,
            Err(error) => {
                let _ = self.abort_prepared_founding_create(prepared, "upload_failed");
                self.note_ratchet_tree_custody_changed();
                return Err(error);
            }
        };
        if let Err(error) = self
            .ratchet_tree_custody()
            .attach_locators(&blob_sha256, &locators)
        {
            let _ = self.abort_prepared_founding_create(prepared, "locator_attach_failed");
            self.note_ratchet_tree_custody_changed();
            return Err(error.into());
        }
        Ok(prepared)
    }

    /// Producer 2 helper: upload the blob for a staged `ExternalReference`
    /// invite commit, attach its locators, and validate the resulting probe
    /// Welcomes against inbox relay limits before publishing.
    pub async fn upload_and_validate_staged_reference_invite(
        &mut self,
        group_id: &GroupId,
        commit_id: &MessageId,
        prepared: &PreparedSessionCommit,
        endpoints: &[String],
    ) -> AccountResult<Option<OversizedEvent>> {
        // Keep the staged commit registered across async upload & probe work so
        // dropping this future recovers cleanly on the next maintenance pass.
        self.note_sealing_commit(prepared.pending);
        let blob = self
            .ratchet_tree_custody()
            .outbound_blob_for_commit(group_id, commit_id)?
            .ok_or_else(|| {
                EngineError::Backend(
                    "staged external invite missing outbound ratchet_tree blob".into(),
                )
            })?;
        let locators = self
            .upload_ratchet_tree_blob_to_endpoints(endpoints, &blob)
            .await?;
        self.ratchet_tree_custody()
            .attach_locators(&blob.blob_sha256, &locators)?;
        self.validate_prepared_reference_invite_before_publish(prepared, &blob.blob_sha256)
            .await
    }

    /// Remaining backoff delay in milliseconds if `group_id` has a queued
    /// intent whose drained Blossom ratchet-tree upload recently failed and is
    /// waiting for its next retry window.
    pub fn queued_ratchet_tree_upload_retry_delay_ms(
        &self,
        group_id: &GroupId,
    ) -> AccountResult<Option<u64>> {
        if self.queued_ratchet_tree_upload_backoff.is_empty() {
            return Ok(None);
        }
        let now_ms = self.wall_clock.now_ms();
        let queued = self
            .session
            .storage
            .list_queued_outbound_intents(group_id)
            .map_err(EngineError::Storage)?;
        let mut earliest_delay: Option<u64> = None;
        for record in &queued {
            if let Some(entry) = self.queued_ratchet_tree_upload_backoff.get(&record.id)
                && entry.next_retry_at_ms > now_ms
            {
                let delay = entry.next_retry_at_ms.saturating_sub(now_ms);
                earliest_delay = Some(earliest_delay.map_or(delay, |prev| prev.min(delay)));
            }
        }
        Ok(earliest_delay)
    }

    pub(super) fn clear_queued_ratchet_tree_upload_backoff(&mut self, intent_id: &MessageId) {
        self.queued_ratchet_tree_upload_backoff.remove(intent_id);
    }

    fn prune_stale_queued_ratchet_tree_upload_backoffs(&mut self, group_id: &GroupId) {
        if let Ok(queued) = self.session.storage.list_queued_outbound_intents(group_id) {
            let active: HashSet<&MessageId> = queued.iter().map(|record| &record.id).collect();
            self.queued_ratchet_tree_upload_backoff
                .retain(|intent_id, entry| {
                    &entry.group_id != group_id || active.contains(intent_id)
                });
        }
    }

    /// Record a failed Blossom upload for a drained queued intent. Returns
    /// `true` once consecutive failures reach
    /// [`QUEUED_RATCHET_TREE_UPLOAD_MAX_ATTEMPTS`] so the caller retires the
    /// intent instead of retrying indefinitely.
    fn record_queued_ratchet_tree_upload_failure(
        &mut self,
        group_id: &GroupId,
        intent_id: &MessageId,
    ) -> bool {
        self.prune_stale_queued_ratchet_tree_upload_backoffs(group_id);
        let next_attempts = self
            .queued_ratchet_tree_upload_backoff
            .get(intent_id)
            .map_or(1, |entry| entry.attempts.saturating_add(1));
        if next_attempts >= QUEUED_RATCHET_TREE_UPLOAD_MAX_ATTEMPTS {
            // Keep the exhausted attempt count in place until retirement
            // commits (cleared by `finish_unstaged_rollback`), with no future
            // retry delay so dropped-seal recovery runs immediately.
            self.queued_ratchet_tree_upload_backoff.insert(
                intent_id.clone(),
                QueuedRatchetTreeUploadBackoff {
                    group_id: group_id.clone(),
                    attempts: next_attempts,
                    next_retry_at_ms: 0,
                },
            );
            return true;
        }
        let delay_ms = queued_ratchet_tree_upload_backoff_ms(next_attempts, intent_id);
        let next_retry_at_ms = self.wall_clock.now_ms().saturating_add(delay_ms);
        self.queued_ratchet_tree_upload_backoff.insert(
            intent_id.clone(),
            QueuedRatchetTreeUploadBackoff {
                group_id: group_id.clone(),
                attempts: next_attempts,
                next_retry_at_ms,
            },
        );
        false
    }

    fn active_device_group_id(&self) -> Option<GroupId> {
        let rows = self.session.storage.app_storage().device_groups().ok()?;
        rows.into_iter()
            .filter(|row| row.trust.is_trusted())
            .filter_map(|row| hex::decode(&row.group_id_hex).ok().map(GroupId::new))
            .find(|gid| {
                self.session
                    .group_record(gid)
                    .is_ok_and(|group| !group.is_terminal())
            })
    }

    /// Whether `device_group_id` currently has an active (non-retained) route
    /// with at least one adapter-admitted publish endpoint according to
    /// `EventSizeLimits::publish_endpoints` (so an all-excluded route fails
    /// closed before publishing a sibling recovery Commit).
    pub(super) fn has_admitted_device_group_publish_endpoints(
        &self,
        device_group_id: &GroupId,
    ) -> bool {
        let limits = self.adapter.event_size_limits();
        self.routing.group_subscriptions().into_iter().any(|route| {
            if route.group_id != *device_group_id || route.retained_since.is_some() {
                return false;
            }
            let target = TransportPublishTarget::Group {
                group_id: route.group_id,
                transport_group_id: route.transport_group_id,
                endpoints: route.endpoints,
            };
            !limits.publish_endpoints(&target).is_empty()
        })
    }

    /// Evaluate an inline `SiblingWelcome` (or `kind 479` `recovery_welcome`)
    /// of `raw_inline_bytes` against Policy A (64 KiB cap) and `device_group_id`'s
    /// group relay limits.
    /// Returns `(needs_external_tree, relay_oversized, inline_explicitly_admitted)`.
    pub(super) async fn evaluate_sibling_welcome_delivery_details(
        &mut self,
        device_group_id: Option<&GroupId>,
        raw_inline_bytes: usize,
    ) -> (bool, bool, bool) {
        let estimated_event_bytes = (raw_inline_bytes.saturating_mul(16) / 9).saturating_add(1_024);
        let device_group_target = device_group_id.and_then(|dg_id| {
            self.routing
                .group_subscriptions()
                .into_iter()
                .find(|route| route.group_id == *dg_id && route.retained_since.is_none())
                .map(|route| TransportPublishTarget::Group {
                    group_id: route.group_id,
                    transport_group_id: route.transport_group_id,
                    endpoints: route.endpoints,
                })
        });
        if let Some(target) = &device_group_target {
            let admitted = self.adapter.event_size_limits().publish_endpoints(target);
            if !admitted.is_empty() {
                self.adapter.warm_event_limits(&admitted).await;
            }
        }
        let limits = self.adapter.event_size_limits();
        let relay_oversized = device_group_target.as_ref().is_some_and(|target| {
            let eps = limits.publish_endpoints(target);
            !eps.is_empty()
                && eps.iter().all(|ep| {
                    limits
                        .effective_max_event_bytes(ep)
                        .is_some_and(|limit| estimated_event_bytes > limit)
                        || limits
                            .max_content_bytes(ep)
                            .is_some_and(|limit| estimated_event_bytes > limit)
                })
        });
        let inline_explicitly_admitted = device_group_target.as_ref().is_some_and(|target| {
            limits.group_inline_explicitly_admitted(
                estimated_event_bytes,
                estimated_event_bytes,
                target,
            )
        });
        let exceeds_threshold = estimated_event_bytes > self.ratchet_tree_inline_threshold_bytes;
        (
            exceeds_threshold || relay_oversized,
            relay_oversized,
            inline_explicitly_admitted,
        )
    }

    /// Evaluate an inline `SiblingWelcome` of `raw_inline_bytes` against
    /// Policy A (64 KiB cap) and `device_group_id`'s group relay limits.
    /// Returns `(needs_external_tree, inline_explicitly_admitted)`.
    pub(super) async fn evaluate_sibling_welcome_delivery(
        &mut self,
        device_group_id: Option<&GroupId>,
        raw_inline_bytes: usize,
    ) -> (bool, bool) {
        let (needs_external_tree, _relay_oversized, inline_explicitly_admitted) = self
            .evaluate_sibling_welcome_delivery_details(device_group_id, raw_inline_bytes)
            .await;
        (needs_external_tree, inline_explicitly_admitted)
    }

    async fn handle_drained_queued_upload_failure(
        &mut self,
        group_id: &GroupId,
        intent_id: &MessageId,
        ext_pending: PendingStateRef,
        inline_explicitly_admitted: bool,
        output: &mut AccountDeviceEffects,
        queue: &mut VecDeque<PublishWork>,
    ) -> AccountResult<DrainedQueuedInviteAction> {
        if inline_explicitly_admitted {
            let fallback = match self
                .session
                .restage_drained_queued_intent(ext_pending, OutboundRatchetTreeMode::Inline)
                .await
            {
                Ok(restaged) => restaged,
                Err(error) => {
                    if self.session.pending_group_id(ext_pending).is_err() {
                        self.forget_sealing_commit(ext_pending);
                    }
                    return Err(error.into());
                }
            };
            self.forget_sealing_commit(ext_pending);
            self.clear_queued_ratchet_tree_upload_backoff(intent_id);
            self.note_ratchet_tree_custody_changed();
            if let SendResult::GroupEvolution {
                msg: inline_commit,
                welcomes: inline_welcomes,
                pending: inline_pending,
            } = fallback
            {
                self.note_sealing_commit(inline_pending);
                return Ok(DrainedQueuedInviteAction::Continue {
                    commit: inline_commit,
                    welcomes: inline_welcomes,
                    pending: inline_pending,
                });
            }
            return Ok(DrainedQueuedInviteAction::Handled);
        }

        if self.record_queued_ratchet_tree_upload_failure(group_id, intent_id) {
            self.queued_seal_refusals.insert(
                ext_pending,
                QueuedSealRefusal::RatchetTreeUploadRefused {
                    intent_id: intent_id.clone(),
                },
            );
            let effects = self.rollback_sealing_commit(ext_pending).await?;
            self.note_ratchet_tree_custody_changed();
            output.pending.push(PendingResolution::RolledBack {
                pending: ext_pending,
            });
            output.absorb_session_effects(effects, queue);
            return Ok(DrainedQueuedInviteAction::Handled);
        }

        // Roll back without retiring the queued intent so the next pass after
        // the armed backoff window retries Blossom upload.
        self.rollback_unstaged_pending(Some(ext_pending), output, queue)
            .await?;
        self.note_ratchet_tree_custody_changed();
        Ok(DrainedQueuedInviteAction::Handled)
    }

    /// Shared restage -> optional probe check -> Blossom upload -> locator
    /// attach -> failure/backoff tail for drained queued `Invite` and
    /// `AddOwnAccountDevices` commits.
    async fn restage_and_upload_drained_queued_intent(
        &mut self,
        request: DrainedQueuedRestage<'_>,
        output: &mut AccountDeviceEffects,
        queue: &mut VecDeque<PublishWork>,
    ) -> AccountResult<DrainedQueuedInviteAction> {
        let DrainedQueuedRestage {
            group_id,
            intent_id,
            pending,
            endpoints,
            probe_recipients,
            inline_explicitly_admitted,
        } = request;
        let restaged = match self
            .session
            .restage_drained_queued_intent(pending, OutboundRatchetTreeMode::ExternalReference)
            .await
        {
            Ok(restaged) => restaged,
            Err(error) => {
                if self.session.pending_group_id(pending).is_err() {
                    self.forget_sealing_commit(pending);
                }
                return Err(error.into());
            }
        };
        self.forget_sealing_commit(pending);
        let SendResult::GroupEvolution {
            msg: ext_commit,
            welcomes: ext_welcomes,
            pending: ext_pending,
        } = restaged
        else {
            return Ok(DrainedQueuedInviteAction::Handled);
        };
        self.note_sealing_commit(ext_pending);

        let Some(blob) = self
            .session
            .ratchet_tree_custody()
            .outbound_blob_for_commit(group_id, &ext_commit.id)?
        else {
            self.rollback_unstaged_pending(Some(ext_pending), output, queue)
                .await?;
            self.note_ratchet_tree_custody_changed();
            return Ok(DrainedQueuedInviteAction::Handled);
        };

        if let Some(recipients) = probe_recipients
            && let Some(probed) = self.probed_reference_welcomes(&ext_welcomes, &blob, endpoints)
            && let Some(size_class) = self.welcome_oversized_for_relays(recipients, &probed).await
        {
            self.queued_seal_refusals.insert(
                ext_pending,
                QueuedSealRefusal::TooLarge {
                    refusal: InviteRefusal::from(OversizedEvent {
                        artifact: OversizedArtifact::Welcome,
                        size_class,
                    }),
                    welcome_ids: Vec::new(),
                },
            );
            let effects = self.rollback_sealing_commit(ext_pending).await?;
            self.clear_queued_ratchet_tree_upload_backoff(intent_id);
            self.note_ratchet_tree_custody_changed();
            output.pending.push(PendingResolution::RolledBack {
                pending: ext_pending,
            });
            output.absorb_session_effects(effects, queue);
            return Ok(DrainedQueuedInviteAction::Handled);
        }

        match self
            .upload_ratchet_tree_blob_to_endpoints(endpoints, &blob)
            .await
        {
            Ok(locators) => {
                if let Err(error) = self
                    .session
                    .ratchet_tree_custody()
                    .attach_locators(&blob.blob_sha256, &locators)
                {
                    self.rollback_unstaged_pending(Some(ext_pending), output, queue)
                        .await?;
                    self.note_ratchet_tree_custody_changed();
                    return Err(error.into());
                }
                self.clear_queued_ratchet_tree_upload_backoff(intent_id);
                self.note_ratchet_tree_custody_changed();
                Ok(DrainedQueuedInviteAction::Continue {
                    commit: ext_commit,
                    welcomes: ext_welcomes,
                    pending: ext_pending,
                })
            }
            Err(AccountError::RatchetTreeBlobUploadFailed) => {
                self.handle_drained_queued_upload_failure(
                    group_id,
                    intent_id,
                    ext_pending,
                    inline_explicitly_admitted,
                    output,
                    queue,
                )
                .await
            }
            Err(other) => {
                // Local persistence/storage failures while recording attempted
                // locators must propagate after rollback without consuming the
                // Blossom upload retry budget or retiring the queued intent.
                self.rollback_unstaged_pending(Some(ext_pending), output, queue)
                    .await?;
                self.note_ratchet_tree_custody_changed();
                Err(other)
            }
        }
    }

    /// Producer 3: inspect an inline `SendIntent::Invite` or
    /// `SendIntent::AddOwnAccountDevices` commit drained from
    /// `queued_outbound_intents` and upgrade it to `ExternalReference` when
    /// Policy A (64 KiB cap) or relay limits require it and all added
    /// recipients support `0xF2E1` with an upload endpoint available.
    pub(super) async fn maybe_upgrade_drained_queued_intent_to_external(
        &mut self,
        commit: TransportMessage,
        welcomes: Vec<OutboundWelcome>,
        pending: PendingStateRef,
        output: &mut AccountDeviceEffects,
        queue: &mut VecDeque<PublishWork>,
    ) -> AccountResult<DrainedQueuedInviteAction> {
        if self.ratchet_tree_uploader.is_none() {
            return Ok(DrainedQueuedInviteAction::Continue {
                commit,
                welcomes,
                pending,
            });
        }

        // Register `pending` before any fallible lookup or `.await` so dropping
        // this future or returning early leaves maintenance able to roll back
        // the unstaged commit cleanly.
        self.note_sealing_commit(pending);

        let Some(record) = self.session.queued_intent_for_pending(pending)? else {
            return Ok(DrainedQueuedInviteAction::Continue {
                commit,
                welcomes,
                pending,
            });
        };
        let intent_id = record.id.clone();

        match &record.intent {
            SendIntent::Invite {
                group_id,
                key_packages,
                ..
            } => {
                if welcomes.is_empty() {
                    return Ok(DrainedQueuedInviteAction::Continue {
                        commit,
                        welcomes,
                        pending,
                    });
                }
                let all_support_ref = !key_packages.is_empty()
                    && key_packages.iter().all(|kp| {
                        self.session
                            .key_package_supports_ratchet_tree_reference(kp)
                            .unwrap_or(false)
                    });
                let endpoints = self.ratchet_tree_upload_endpoints(Some(group_id));
                if !all_support_ref || endpoints.is_empty() {
                    return Ok(DrainedQueuedInviteAction::Continue {
                        commit,
                        welcomes,
                        pending,
                    });
                }

                let recipients: Vec<MemberId> = welcomes
                    .iter()
                    .map(|welcome| welcome.recipient.clone())
                    .collect();
                self.warm_size_check_limits_for_group_and_recipients(Some(group_id), &recipients)
                    .await;
                let decision = self.evaluate_inline_welcomes(&recipients, &welcomes).await;
                if !decision.needs_external_tree() {
                    self.clear_queued_ratchet_tree_upload_backoff(&intent_id);
                    return Ok(DrainedQueuedInviteAction::Continue {
                        commit,
                        welcomes,
                        pending,
                    });
                }

                // Do not upload a blob if the Add Commit itself already exceeds every
                // group relay's known limit: let the normal refusal path retire it.
                if self.oversized_invite_events(&commit, &[]).is_some() {
                    self.clear_queued_ratchet_tree_upload_backoff(&intent_id);
                    return Ok(DrainedQueuedInviteAction::Continue {
                        commit,
                        welcomes,
                        pending,
                    });
                }

                self.restage_and_upload_drained_queued_intent(
                    DrainedQueuedRestage {
                        group_id,
                        intent_id: &intent_id,
                        pending,
                        endpoints: &endpoints,
                        probe_recipients: Some(&recipients),
                        inline_explicitly_admitted: decision.inline_explicitly_admitted,
                    },
                    output,
                    queue,
                )
                .await
            }
            SendIntent::AddOwnAccountDevices {
                group_id, siblings, ..
            } => {
                let all_support_ref = !siblings.is_empty()
                    && siblings.iter().all(|sibling| {
                        self.session
                            .private_key_package_supports_ratchet_tree_reference(
                                &sibling.key_package,
                            )
                            .unwrap_or(false)
                    });
                let endpoints = self.ratchet_tree_upload_endpoints(Some(group_id));
                if !all_support_ref || endpoints.is_empty() {
                    return Ok(DrainedQueuedInviteAction::Continue {
                        commit,
                        welcomes,
                        pending,
                    });
                }
                let Some(raw_inline_bytes) = self
                    .session
                    .staged_sibling_welcome_max_bytes(group_id, &commit.id)?
                else {
                    return Ok(DrainedQueuedInviteAction::Continue {
                        commit,
                        welcomes,
                        pending,
                    });
                };
                let device_group_id = self.active_device_group_id();
                let (needs_external_tree, inline_explicitly_admitted) = self
                    .evaluate_sibling_welcome_delivery(device_group_id.as_ref(), raw_inline_bytes)
                    .await;
                if !needs_external_tree {
                    self.clear_queued_ratchet_tree_upload_backoff(&intent_id);
                    return Ok(DrainedQueuedInviteAction::Continue {
                        commit,
                        welcomes,
                        pending,
                    });
                }

                self.restage_and_upload_drained_queued_intent(
                    DrainedQueuedRestage {
                        group_id,
                        intent_id: &intent_id,
                        pending,
                        endpoints: &endpoints,
                        probe_recipients: None,
                        inline_explicitly_admitted,
                    },
                    output,
                    queue,
                )
                .await
            }
            _ => Ok(DrainedQueuedInviteAction::Continue {
                commit,
                welcomes,
                pending,
            }),
        }
    }

    /// Producer 4: complete `old_group_id`'s `ReInit` Phase 2 using Policy A
    /// (64 KiB threshold + NIP-11 limits + predecessor-then-deployment Blossom
    /// fallback + explicit-room inline fallback).
    pub(super) async fn complete_reinit_phase2_with_ratchet_tree_delivery(
        &mut self,
        old_group_id: &GroupId,
    ) -> AccountResult<AccountDeviceEffects> {
        let (primary_endpoints, fallback_endpoints) =
            self.reinit_ratchet_tree_upload_endpoints(old_group_id);
        let measured = if primary_endpoints.is_empty() {
            None
        } else {
            self.measure_reinit_phase2_inline_welcomes(old_group_id)?
        };
        let Some(measured) = measured.filter(|m| m.all_support_ratchet_tree_ref) else {
            return self.complete_reinit_phase2_inline(old_group_id).await;
        };
        let recipients: Vec<MemberId> = measured
            .welcomes
            .iter()
            .map(|welcome| welcome.recipient.clone())
            .collect();
        self.warm_size_check_limits_for_group_and_recipients(None, &recipients)
            .await;
        let decision = self
            .evaluate_inline_welcomes(&recipients, &measured.welcomes)
            .await;
        if !decision.needs_external_tree() {
            return self.complete_reinit_phase2_inline(old_group_id).await;
        }

        let prepared = self.prepare_reinit_phase2_reference(old_group_id)?;
        let blob_sha256 = *prepared.blob_sha256();
        let uploaded = match self.ratchet_tree_custody().outbound_blob(&blob_sha256)? {
            Some(blob) => {
                let uploaded_locators = match self
                    .upload_ratchet_tree_blob_to_endpoints(&primary_endpoints, &blob)
                    .await
                {
                    Ok(locators) => Ok(locators),
                    Err(AccountError::RatchetTreeBlobUploadFailed)
                        if !fallback_endpoints.is_empty() =>
                    {
                        self.upload_ratchet_tree_blob_to_endpoints(&fallback_endpoints, &blob)
                            .await
                    }
                    Err(err) => Err(err),
                };
                uploaded_locators.and_then(|locators| {
                    Ok(self
                        .ratchet_tree_custody()
                        .attach_locators(&blob_sha256, &locators)?)
                })
            }
            None => Err(AccountError::RatchetTreeBlobUploadFailed),
        };
        let result = match uploaded {
            Ok(()) => self.commit_prepared_reinit_phase2(prepared).await,
            Err(AccountError::RatchetTreeBlobUploadFailed) => {
                let _ = self.abort_prepared_reinit_phase2(prepared, "upload_failed");
                if decision.inline_explicitly_admitted {
                    self.complete_reinit_phase2_inline(old_group_id).await
                } else {
                    Err(AccountError::RatchetTreeBlobUploadFailed)
                }
            }
            Err(error) => {
                let _ = self.abort_prepared_reinit_phase2(prepared, "upload_failed");
                Err(error)
            }
        };
        self.note_ratchet_tree_custody_changed();
        result
    }

    /// Producer 5: send `SendIntent::AddOwnAccountDevices` through the unified
    /// Policy A tree-delivery coordinator.
    ///
    /// Sibling Welcomes travel inside the device group (not kind-1059 inbox
    /// relays), so relay limits and explicit-room fallback are evaluated
    /// against `device_group_id`'s group relays when known.
    pub async fn send_add_own_account_devices_with_ratchet_tree_delivery(
        &mut self,
        intent: SendIntent,
        device_group_id: Option<&GroupId>,
        audit_context: AuditEventContext,
    ) -> AccountResult<AccountDeviceEffects> {
        let SendIntent::AddOwnAccountDevices {
            ref group_id,
            ref siblings,
            ref forwarded,
        } = intent
        else {
            return self.send_with_audit_context(intent, audit_context).await;
        };
        let group_id = group_id.clone();

        let endpoints = self.ratchet_tree_upload_endpoints(Some(&group_id));
        if endpoints.is_empty() {
            return self.send_with_audit_context(intent, audit_context).await;
        }

        let (raw_inline_bytes, all_support_ref) =
            match self.measure_inline_sibling_add_welcome(&group_id, siblings, forwarded.clone()) {
                Ok(measured) => measured,
                Err(_) => {
                    return self.send_with_audit_context(intent, audit_context).await;
                }
            };
        if !all_support_ref {
            return self.send_with_audit_context(intent, audit_context).await;
        }

        let (needs_external_tree, inline_explicitly_admitted) = self
            .evaluate_sibling_welcome_delivery(device_group_id, raw_inline_bytes)
            .await;
        if !needs_external_tree {
            return self.send_with_audit_context(intent, audit_context).await;
        }

        let staged = self
            .confirm_host_change_without_publish_with_ratchet_tree_mode_and_audit_context(
                intent.clone(),
                OutboundRatchetTreeMode::ExternalReference,
                &endpoints,
                audit_context.clone(),
            )
            .await?;
        let effects = match staged {
            PreparedSessionSend::Commit(prepared) => {
                // Keep the staged commit registered across the async Blossom
                // upload so dropping this future recovers via maintenance.
                self.note_sealing_commit(prepared.pending);
                let commit_id = prepared
                    .effects()
                    .publish
                    .iter()
                    .find_map(|work| match work {
                        PublishWork::GroupEvolution { msg, .. } => Some(msg.id.clone()),
                        _ => None,
                    })
                    .ok_or_else(|| {
                        EngineError::Backend(
                            "staged sibling Add missing GroupEvolution work".into(),
                        )
                    })?;
                let blob = self
                    .ratchet_tree_custody()
                    .outbound_blob_for_commit(&group_id, &commit_id)?
                    .ok_or_else(|| {
                        EngineError::Backend(
                            "staged external sibling Add missing outbound ratchet_tree blob".into(),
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
                            let _ = self.rollback_prepared_session_commit(prepared).await;
                            self.note_ratchet_tree_custody_changed();
                            return Err(error.into());
                        }
                        let (session_effects, _) = prepared.into_effects_and_welcomes();
                        self.publish_prepared_session_effects_with_audit_context(
                            session_effects,
                            audit_context,
                        )
                        .await?
                    }
                    Err(AccountError::RatchetTreeBlobUploadFailed) => {
                        let _ = self.rollback_prepared_session_commit(prepared).await;
                        self.note_ratchet_tree_custody_changed();
                        if !inline_explicitly_admitted {
                            return Err(AccountError::RatchetTreeBlobUploadFailed);
                        }
                        return self
                            .send_with_audit_context(intent, audit_context)
                            .await
                            .map_err(|error| match error {
                                AccountError::Engine(EngineError::EventTooLarge { .. }) => {
                                    AccountError::RatchetTreeBlobUploadFailed
                                }
                                other => other,
                            });
                    }
                    Err(error) => {
                        let _ = self.rollback_prepared_session_commit(prepared).await;
                        self.note_ratchet_tree_custody_changed();
                        return Err(error);
                    }
                }
            }
            PreparedSessionSend::Queued(session_effects) => {
                self.publish_prepared_session_effects_with_audit_context(
                    session_effects,
                    audit_context,
                )
                .await?
            }
            PreparedSessionSend::Refused(effects) => *effects,
        };
        self.note_ratchet_tree_custody_changed();
        Ok(effects)
    }
}

#[cfg(test)]
mod tests {
    use super::split_reinit_upload_endpoints;

    #[test]
    fn reinit_upload_fallback_preserves_case_distinct_canonical_paths() {
        let predecessor = vec!["https://media.example/Trees".to_owned()];
        let deployment = vec![
            "https://media.example/Trees".to_owned(),
            "https://media.example/trees".to_owned(),
        ];
        let (primary, fallback) = split_reinit_upload_endpoints(predecessor, deployment);
        assert_eq!(primary, vec!["https://media.example/Trees"]);
        assert_eq!(fallback, vec!["https://media.example/trees"]);
    }
}

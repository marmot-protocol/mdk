//! Sender-side Blossom custody lifecycle (`R5`, `R8`, `R12`, `#3516` PR 5):
//!
//! - Endpoint selection: prefers group `default_blob_endpoints` (`blossom-v1`),
//!   falling back to the inviter's `new_group_media_endpoints`, capped at 2.
//! - Pre-publish upload (`R5`): uploads encrypted padded ciphertext via a fresh
//!   ephemeral key per blob and short-lived BUD-02 auth, returning extensionless
//!   canonical `blossom-v1` locators.
//! - Off-worker maintenance (`R8`): reconciles deadlines (`available_until`),
//!   verifies/repairs live `Released` blobs strictly before `available_until`,
//!   and issues authenticated `DELETE`s for `Condemned` blobs without ever
//!   deleting `Released` blobs early on completion evidence.

use std::collections::HashSet;

use bytes::Bytes;
use cgka_traits::GroupId;
use cgka_traits::app_components::BLOSSOM_LOCATOR_KIND_V1;
use cgka_traits::ratchet_tree_reference::{
    OutboundRatchetTreeBlob, OutboundRatchetTreeBlobMetadata, OutboundRatchetTreeBlobState,
    RatchetTreeInviteCustodyState, RatchetTreeLocator,
};
use sha2::{Digest as _, Sha256};
use tracing::{info, warn};
use url::Url;

use super::AppClient;
use crate::media::{
    BlossomHttpTransport, RatchetTreeHeadStatus, blossom_upload_endpoint_allowed,
    delete_ratchet_tree_blob, head_ratchet_tree_blob, upload_ratchet_tree_blob,
};
use crate::{AppError, unix_now_seconds};

const TRACE_TARGET: &str = "marmot_app::client::ratchet_tree_custody";

/// Maximum Blossom upload endpoints per upload tier / recorded per outbound ratchet-tree blob (`R5`).
pub(crate) const MAX_RATCHET_TREE_UPLOAD_ENDPOINTS: usize = 2;

const CUSTODY_RETRY_BASE_SECS: u64 = 15;
const CUSTODY_RETRY_MAX_SECS: u64 = 3600;
/// Minimum delay before the one-time early jittered availability check after
/// upload while an invitee still lacks completion evidence (2 hours).
const CUSTODY_EARLY_REPAIR_CHECK_MIN_SECS: u64 = 2 * 60 * 60;
/// Maximum delay before the one-time early jittered availability check after
/// upload (8 hours), ensuring early blob loss is repaired inside an online
/// recipient's initial retry window before switching to the 7–14 day cadence.
const CUSTODY_EARLY_REPAIR_CHECK_MAX_SECS: u64 = 8 * 60 * 60;
/// Total `VerifyAndRepair` attempts per scheduled check slot (1 initial check
/// plus 2 quick retries at `+15s` and `+30s`) before waiting for the next
/// jittered `[interval, 2 * interval]` slot (`marmot-protocol/mdk#4432`).
const CUSTODY_REPAIR_ATTEMPTS_PER_SLOT: u32 = 3;
/// Maximum age of an in-memory failed-locator subset used during a quick-retry
/// burst; if the process sleeps past this window, re-verify all locators so
/// `last_verified_at` is never recorded for a server checked long ago.
const CUSTODY_REPAIR_FAILED_LOCATORS_TTL_SECS: u64 = 15 * 60;
const ORPHAN_FOUNDING_RECONCILE_AGE_SECS: u64 = 600;

fn custody_retry_backoff_secs(attempt: u32) -> u64 {
    let shift = attempt.saturating_sub(1).min(8);
    CUSTODY_RETRY_BASE_SECS
        .saturating_mul(1_u64 << shift)
        .min(CUSTODY_RETRY_MAX_SECS)
}

/// Deterministic jittered next check timestamp in
/// `[anchor + min_delay_secs, anchor + max_delay_secs]` keyed by the account
/// database's device-local `store_epoch`, `blob_sha256`, and `anchor`.
fn jittered_repair_check_window(
    blob_sha256: &[u8; 32],
    anchor: u64,
    min_delay_secs: u64,
    max_delay_secs: u64,
    jitter_seed: &[u8],
) -> u64 {
    let mut hasher = Sha256::new();
    hasher.update(b"marmot-ratchet-tree-custody-jitter-v1");
    hasher.update(jitter_seed);
    hasher.update(blob_sha256);
    hasher.update(anchor.to_be_bytes());
    let digest = hasher.finalize();
    let raw = u64::from_be_bytes(digest[..8].try_into().expect("sha256 has >= 8 bytes"));
    let range = max_delay_secs.saturating_sub(min_delay_secs);
    let span = u128::from(range).saturating_add(1);
    let jitter = ((u128::from(raw) * span) >> 64) as u64;
    anchor.saturating_add(min_delay_secs).saturating_add(jitter)
}

/// Deterministic jittered next check timestamp in
/// `[anchor + interval_secs, anchor + 2 * interval_secs]` keyed by the account
/// database's device-local `store_epoch`, `blob_sha256`, and `anchor`.
fn jittered_repair_check_due_at(
    blob_sha256: &[u8; 32],
    anchor: u64,
    interval_secs: u64,
    jitter_seed: &[u8],
) -> u64 {
    jittered_repair_check_window(
        blob_sha256,
        anchor,
        interval_secs,
        interval_secs.saturating_mul(2),
        jitter_seed,
    )
}

/// Earliest unix second at which a `Released` blob with an active unjoined
/// invitee is due for a `HEAD` availability check (`marmot-protocol/mdk#4432`).
///
/// For `interval_secs > 0`:
/// - Before the first verification (`last_verified_at.is_none()`), when
///   `interval_secs >= CUSTODY_EARLY_REPAIR_CHECK_MAX_SECS`, schedules one
///   early jittered check in `[uploaded_at + 2h, uploaded_at + 8h]` so early
///   Blossom loss is repaired while an online recipient is still in its fast
///   retry phase (zero probes ever fire if all invitees join before then).
/// - After the first verification (or when `interval_secs` is already shorter
///   than the early window), schedules checks in `[anchor + interval_secs,
///   anchor + 2 * interval_secs]` (7–14 days by default, yielding at most 5
///   total scheduled checks over the 30-day custody window), desynchronized
///   across blobs and consecutive checks, unpredictable to Blossom servers,
///   and stable across restarts.
/// - Failed checks allow a bounded per-slot burst of
///   [`CUSTODY_REPAIR_ATTEMPTS_PER_SLOT`] total tries (initial + 2 quick
///   retries on failed locators) before falling back to the full
///   `[interval_secs, 2 * interval_secs]` jittered cadence persisted via
///   `next_retry_at`.
///
/// For `interval_secs == 0` (test override for immediate repair verification),
/// runs once immediately while `last_verified_at` is `None`, then waits 1s so
/// a single pass does not spin in the same unix second.
fn repair_check_due_at(
    blob: &OutboundRatchetTreeBlobMetadata,
    interval_secs: u64,
    jitter_seed: &[u8],
) -> u64 {
    if interval_secs == 0 {
        return blob
            .last_verified_at
            .map_or(0, |verified_at| verified_at.saturating_add(1));
    }
    if let Some(verified_at) = blob.last_verified_at {
        return jittered_repair_check_due_at(
            &blob.blob_sha256,
            verified_at,
            interval_secs,
            jitter_seed,
        );
    }
    let anchor = blob.uploaded_at.unwrap_or(blob.created_at);
    if interval_secs >= CUSTODY_EARLY_REPAIR_CHECK_MAX_SECS {
        jittered_repair_check_window(
            &blob.blob_sha256,
            anchor,
            CUSTODY_EARLY_REPAIR_CHECK_MIN_SECS,
            CUSTODY_EARLY_REPAIR_CHECK_MAX_SECS,
            jitter_seed,
        )
    } else {
        jittered_repair_check_due_at(&blob.blob_sha256, anchor, interval_secs, jitter_seed)
    }
}

/// Next repair-check timestamp for a `Released` blob strictly before its
/// `available_until` deadline, incorporating any pending retry backoff.
fn next_blob_repair_due_at(
    blob: &OutboundRatchetTreeBlobMetadata,
    interval_secs: u64,
    jitter_seed: &[u8],
) -> Option<u64> {
    let until = blob.available_until?;
    let check_due = repair_check_due_at(blob, interval_secs, jitter_seed);
    let due = blob
        .next_retry_at
        .map_or(check_due, |retry| retry.max(check_due));
    (due < until).then_some(due)
}

fn push_unique_allowed_endpoint(
    out: &mut Vec<String>,
    seen: &mut HashSet<String>,
    raw: &str,
    allow_loopback: bool,
) {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() || out.len() >= MAX_RATCHET_TREE_UPLOAD_ENDPOINTS {
        return;
    }
    // A tree uploaded where no canonical `blossom-v1` locator can name it
    // reaches no one (an upper-case host or a default port is spelled
    // differently once parsed), so such an endpoint is not one to choose
    // (mdk#4199).
    if !blossom_upload_endpoint_allowed(trimmed, allow_loopback)
        || RatchetTreeLocator::canonical_blossom_v1(trimmed, &[0; 32]).is_err()
    {
        return;
    }
    if seen.insert(trimmed.to_owned()) {
        out.push(trimmed.to_owned());
    }
}

/// The deployment's `new_group_media_endpoints` a ratchet tree may be
/// uploaded to, at most [`MAX_RATCHET_TREE_UPLOAD_ENDPOINTS`]:
/// [`AppClient::ratchet_tree_upload_endpoints`] falls back to these for a
/// group whose policy names none, so with any of them every group has one.
pub(crate) fn deployment_ratchet_tree_upload_endpoints(app: &crate::MarmotApp) -> Vec<String> {
    let allow_loopback = app.allow_loopback_blob_endpoints();
    let mut endpoints = Vec::with_capacity(MAX_RATCHET_TREE_UPLOAD_ENDPOINTS);
    let mut seen = HashSet::new();
    for endpoint in &app.deployment().new_group_media_endpoints {
        push_unique_allowed_endpoint(&mut endpoints, &mut seen, endpoint, allow_loopback);
    }
    endpoints
}

fn locator_server_root(locator_value: &str, blob_sha256: &[u8; 32]) -> Option<String> {
    let mut url = Url::parse(locator_value).ok()?;
    let sha_hex = hex::encode(blob_sha256);
    let stripped = url
        .path()
        .trim_end_matches('/')
        .strip_suffix(&sha_hex)?
        .trim_end_matches('/')
        .to_owned();
    url.set_path(&stripped);
    url.set_query(None);
    url.set_fragment(None);
    Some(url.to_string().trim_end_matches('/').to_owned())
}

/// Build up to two canonical `blossom-v1` locators for `blob_sha256` from
/// pre-validated endpoints.
pub(crate) fn canonical_blossom_locators(
    endpoints: &[String],
    blob_sha256: &[u8; 32],
) -> Vec<RatchetTreeLocator> {
    RatchetTreeLocator::canonical_blossom_v1_list(endpoints, blob_sha256)
}

/// Detached background Blossom custody operation prepared on `AppClient` and
/// run off the account worker thread (`HEAD` repair or `DELETE` sweep).
pub(crate) struct RatchetTreeCustodyWork {
    blob_sha256: [u8; 32],
    op: CustodyWorkOp,
}

enum CustodyWorkOp {
    Delete {
        upload_secret_key: [u8; 32],
        locators: Vec<RatchetTreeLocator>,
        delete_attempts: u32,
        transport: BlossomHttpTransport,
    },
    VerifyAndRepair {
        blob_size: u32,
        available_until: u64,
        ciphertext: Bytes,
        upload_secret_key: [u8; 32],
        locators: Vec<RatchetTreeLocator>,
        attempts: u32,
        transport: BlossomHttpTransport,
    },
}

/// Result returned from executing one [`RatchetTreeCustodyWork`] off-worker.
pub(crate) struct RatchetTreeCustodyOutcome {
    blob_sha256: [u8; 32],
    result: CustodyWorkResult,
}

enum CustodyWorkResult {
    Deleted {
        remaining_locators: Vec<RatchetTreeLocator>,
        delete_attempts: u32,
    },
    Verified {
        attempts: u32,
        failed_locators: Vec<RatchetTreeLocator>,
        all_ok: bool,
        past_deadline: bool,
    },
}

impl RatchetTreeCustodyWork {
    pub(crate) async fn run(self) -> RatchetTreeCustodyOutcome {
        let blob_sha256 = self.blob_sha256;
        let result = match self.op {
            CustodyWorkOp::Delete {
                upload_secret_key,
                locators,
                delete_attempts,
                transport,
            } => {
                let mut remaining_locators = Vec::new();
                for locator in locators {
                    if locator.kind != BLOSSOM_LOCATOR_KIND_V1 {
                        continue;
                    }
                    if let Err(err) = delete_ratchet_tree_blob(
                        &locator,
                        &blob_sha256,
                        &upload_secret_key,
                        &transport,
                    )
                    .await
                    {
                        warn!(
                            target: TRACE_TARGET,
                            method = "RatchetTreeCustodyWork::run",
                            error_kind = err.privacy_safe_kind(),
                            "failed deleting condemned ratchet_tree blob from Blossom; will retry"
                        );
                        remaining_locators.push(locator);
                    }
                }
                CustodyWorkResult::Deleted {
                    remaining_locators,
                    delete_attempts: delete_attempts.saturating_add(1),
                }
            }
            CustodyWorkOp::VerifyAndRepair {
                blob_size,
                available_until,
                ciphertext,
                upload_secret_key,
                locators,
                attempts,
                transport,
            } => {
                if unix_now_seconds() >= available_until {
                    CustodyWorkResult::Verified {
                        attempts,
                        failed_locators: Vec::new(),
                        all_ok: false,
                        past_deadline: true,
                    }
                } else if locators.is_empty() {
                    CustodyWorkResult::Verified {
                        attempts,
                        failed_locators: Vec::new(),
                        all_ok: false,
                        past_deadline: false,
                    }
                } else {
                    let mut all_ok = true;
                    let mut past_deadline = false;
                    let mut failed_locators = Vec::new();
                    for locator in &locators {
                        if locator.kind != BLOSSOM_LOCATOR_KIND_V1 {
                            continue;
                        }
                        if unix_now_seconds() >= available_until {
                            past_deadline = true;
                            all_ok = false;
                            break;
                        }
                        match head_ratchet_tree_blob(locator, u64::from(blob_size), &transport)
                            .await
                        {
                            RatchetTreeHeadStatus::Present => {}
                            RatchetTreeHeadStatus::TransientError => {
                                all_ok = false;
                                failed_locators.push(locator.clone());
                            }
                            RatchetTreeHeadStatus::Missing => {
                                if unix_now_seconds() >= available_until {
                                    past_deadline = true;
                                    all_ok = false;
                                    break;
                                }
                                let Some(server_root) =
                                    locator_server_root(&locator.value, &blob_sha256)
                                else {
                                    all_ok = false;
                                    failed_locators.push(locator.clone());
                                    continue;
                                };
                                if let Err(err) = upload_ratchet_tree_blob(
                                    &server_root,
                                    ciphertext.clone(),
                                    &blob_sha256,
                                    &upload_secret_key,
                                    &transport,
                                )
                                .await
                                {
                                    warn!(
                                        target: TRACE_TARGET,
                                        method = "RatchetTreeCustodyWork::run",
                                        error_kind = err.privacy_safe_kind(),
                                        "re-upload repair for missing live ratchet_tree blob failed"
                                    );
                                    all_ok = false;
                                    failed_locators.push(locator.clone());
                                }
                            }
                        }
                    }
                    CustodyWorkResult::Verified {
                        attempts,
                        failed_locators,
                        all_ok,
                        past_deadline,
                    }
                }
            }
        };
        RatchetTreeCustodyOutcome {
            blob_sha256,
            result,
        }
    }
}

impl AppClient {
    /// Upload an outbound ratchet-tree ciphertext to at most two Blossom endpoints,
    /// persisting each attempted canonical locator durably before issuing PUT (`Codex` Round 1 #1).
    ///
    /// Succeeds once at least one endpoint verifies hash and size and serves the
    /// canonical extensionless GET URL (`R5`), else returns `AppError::RatchetTreeBlobUploadFailed`.
    pub(crate) async fn upload_ratchet_tree_blob_to_endpoints(
        &self,
        endpoints: &[String],
        blob: &OutboundRatchetTreeBlob,
    ) -> Result<Vec<RatchetTreeLocator>, AppError> {
        let canonical_locators = canonical_blossom_locators(endpoints, &blob.blob_sha256);
        if canonical_locators.is_empty() {
            return Err(AppError::RatchetTreeBlobUploadFailed);
        }
        let payload = Bytes::copy_from_slice(&blob.ciphertext);
        let mut locators = Vec::new();
        for (server, canonical) in endpoints
            .iter()
            .take(MAX_RATCHET_TREE_UPLOAD_ENDPOINTS)
            .filter_map(|server| {
                RatchetTreeLocator::canonical_blossom_v1(server, &blob.blob_sha256)
                    .ok()
                    .map(|loc| (server, loc))
            })
        {
            self.runtime.record_staged_ratchet_tree_attempted_locators(
                &blob.blob_sha256,
                std::slice::from_ref(&canonical),
            )?;
            match upload_ratchet_tree_blob(
                server,
                payload.clone(),
                &blob.blob_sha256,
                &blob.upload_secret_key,
                &self.blossom_http_transport,
            )
            .await
            {
                Ok(locator) => {
                    if !locators.contains(&locator) {
                        locators.push(locator);
                    }
                }
                Err(err) => {
                    warn!(
                        target: TRACE_TARGET,
                        method = "upload_ratchet_tree_blob_to_endpoints",
                        error_kind = err.privacy_safe_kind(),
                        "Blossom endpoint rejected or failed ratchet_tree upload"
                    );
                }
            }
        }
        if locators.is_empty() {
            Err(AppError::RatchetTreeBlobUploadFailed)
        } else {
            Ok(locators)
        }
    }

    /// Resolve up to two usable Blossom upload endpoints from a terminal
    /// `ReInit` predecessor's settled tombstone (`encrypted-media.v2`
    /// `blossom-v1` `default_blob_endpoints`, `mdk#4432`). Returns empty if the
    /// group is not reinitialized or carries no usable Blossom endpoint.
    pub(crate) fn reinit_predecessor_ratchet_tree_upload_endpoints(
        &self,
        old_group_id: &GroupId,
    ) -> Vec<String> {
        self.runtime
            .group_record(old_group_id)
            .ok()
            .and_then(|group| group.reinitialized)
            .map(|tombstone| self.tombstone_ratchet_tree_upload_endpoints(&tombstone))
            .unwrap_or_default()
    }

    fn tombstone_ratchet_tree_upload_endpoints(
        &self,
        tombstone: &cgka_traits::ReInitTombstone,
    ) -> Vec<String> {
        let allow_loopback = self.app.allow_loopback_blob_endpoints();
        let mut endpoints = Vec::with_capacity(MAX_RATCHET_TREE_UPLOAD_ENDPOINTS);
        let mut seen = HashSet::new();
        for base_url in
            marmot_session::reinit_tombstone_encrypted_media_v2_blossom_endpoints(tombstone)
        {
            push_unique_allowed_endpoint(&mut endpoints, &mut seen, &base_url, allow_loopback);
        }
        endpoints
    }

    /// Resolve up to two Blossom upload endpoints for an outbound ratchet-tree
    /// blob: group `default_blob_endpoints` (`blossom-v1`) if present and
    /// usable (reading from the settled `ReInitTombstone` for terminal
    /// `ReInit` predecessors whose live MLS state was deleted), otherwise the
    /// inviter's `new_group_media_endpoints` (`R5`, `mdk#4432`).
    pub(crate) fn ratchet_tree_upload_endpoints(&self, group_id: Option<&GroupId>) -> Vec<String> {
        let allow_loopback = self.app.allow_loopback_blob_endpoints();
        let mut endpoints = Vec::with_capacity(MAX_RATCHET_TREE_UPLOAD_ENDPOINTS);
        let mut seen = HashSet::new();

        if let Some(group_id) = group_id {
            if let Ok(group) = self.runtime.group_record(group_id)
                && let Some(tombstone) = group.reinitialized.as_ref()
            {
                endpoints = self.tombstone_ratchet_tree_upload_endpoints(tombstone);
            } else if let Ok(policy) = self.encrypted_media_policy_for_group(group_id) {
                let allows_blossom = policy.allowed_locator_kinds.is_empty()
                    || policy
                        .allowed_locator_kinds
                        .iter()
                        .any(|kind| kind == BLOSSOM_LOCATOR_KIND_V1);
                if allows_blossom {
                    for endpoint in policy.default_blob_endpoints {
                        if endpoint.locator_kind == BLOSSOM_LOCATOR_KIND_V1 {
                            push_unique_allowed_endpoint(
                                &mut endpoints,
                                &mut seen,
                                &endpoint.base_url,
                                allow_loopback,
                            );
                        }
                    }
                }
            }
        }

        if endpoints.is_empty() {
            endpoints = deployment_ratchet_tree_upload_endpoints(&self.app);
        }
        endpoints
    }

    /// Wake `Job::RatchetTreeCustody` on the worker's next turn.
    pub(crate) fn note_ratchet_tree_custody_changed(&self) {
        self.ratchet_tree_custody_changed
            .store(true, std::sync::atomic::Ordering::Release);
    }

    fn custody_jitter_seed(&self) -> Result<Vec<u8>, AppError> {
        let storage = self.app.account_storage(&self.state.label)?;
        Ok(storage
            .app_storage()
            .chat_presentation_version()?
            .store_epoch)
    }

    /// Earliest unix second at which ratchet-tree custody reconciliation,
    /// `HEAD` verification/repair, or condemned deletion is due.
    pub(crate) fn ratchet_tree_custody_next_at(&self) -> Option<u64> {
        if self.signing_out() {
            return None;
        }
        let policy = self.runtime.ratchet_tree_custody_policy();
        let Ok(blobs) = self
            .runtime
            .list_outbound_ratchet_tree_blob_metadata(None, None)
        else {
            return Some(0);
        };
        let Ok(active_custody) = self
            .runtime
            .list_ratchet_tree_invite_custody(None, Some(RatchetTreeInviteCustodyState::Active))
        else {
            return Some(0);
        };
        let mut next: Option<u64> = None;
        let mut consider = |ts: u64| {
            next = Some(match next {
                Some(current) => current.min(ts),
                None => ts,
            });
        };
        let mut active_blobs = HashSet::new();
        for record in active_custody {
            if record.released_at != 0 {
                active_blobs.insert(record.blob_sha256);
                consider(record.available_until);
            }
        }
        let mut jitter_seed: Option<Vec<u8>> = None;
        for blob in blobs {
            if self
                .ratchet_tree_custody_in_flight
                .contains(&blob.blob_sha256)
            {
                continue;
            }
            match blob.state {
                OutboundRatchetTreeBlobState::PendingUpload
                | OutboundRatchetTreeBlobState::Uploaded => {
                    if blob.origin_commit_id.is_none() {
                        consider(
                            blob.created_at
                                .saturating_add(ORPHAN_FOUNDING_RECONCILE_AGE_SECS),
                        );
                    }
                }
                OutboundRatchetTreeBlobState::Released => {
                    if let Some(until) = blob.available_until {
                        consider(until);
                    }
                    if active_blobs.contains(&blob.blob_sha256) {
                        let seed = if policy.repair_check_interval_secs == 0 {
                            &[][..]
                        } else {
                            if jitter_seed.is_none() {
                                let Ok(loaded) = self.custody_jitter_seed() else {
                                    return Some(0);
                                };
                                jitter_seed = Some(loaded);
                            }
                            jitter_seed.as_deref().unwrap_or(&[])
                        };
                        if let Some(due) =
                            next_blob_repair_due_at(&blob, policy.repair_check_interval_secs, seed)
                        {
                            consider(due);
                        }
                    }
                }
                OutboundRatchetTreeBlobState::Condemned => {
                    consider(blob.next_retry_at.unwrap_or(0));
                }
            }
        }
        next
    }

    /// Reconcile deadlines locally and prepare at most one off-worker Blossom
    /// `HEAD` repair or `DELETE` operation without blocking the account worker.
    pub(crate) fn prepare_ratchet_tree_custody_work(
        &mut self,
    ) -> Result<Option<RatchetTreeCustodyWork>, AppError> {
        self.prepare_ratchet_tree_custody_work_at(unix_now_seconds())
    }

    fn prepare_ratchet_tree_custody_work_at(
        &mut self,
        now: u64,
    ) -> Result<Option<RatchetTreeCustodyWork>, AppError> {
        if self.signing_out() {
            return Ok(None);
        }
        let _ = self.runtime.reconcile_ratchet_tree_custody(now)?;

        if let Some(meta) = self
            .runtime
            .list_outbound_ratchet_tree_blob_metadata(
                None,
                Some(OutboundRatchetTreeBlobState::Condemned),
            )?
            .into_iter()
            .find(|blob| {
                !self
                    .ratchet_tree_custody_in_flight
                    .contains(&blob.blob_sha256)
                    && blob.next_retry_at.is_none_or(|at| at <= now)
            })
            && let Some(blob) = self.runtime.outbound_ratchet_tree_blob(&meta.blob_sha256)?
        {
            self.ratchet_tree_repair_failed_locators
                .remove(&blob.blob_sha256);
            self.ratchet_tree_custody_in_flight.insert(blob.blob_sha256);
            return Ok(Some(RatchetTreeCustodyWork {
                blob_sha256: blob.blob_sha256,
                op: CustodyWorkOp::Delete {
                    upload_secret_key: blob.upload_secret_key,
                    locators: blob.locators.clone(),
                    delete_attempts: blob.delete_attempts,
                    transport: self.blossom_http_transport.clone(),
                },
            }));
        }

        let active_blobs: HashSet<[u8; 32]> = self
            .runtime
            .list_ratchet_tree_invite_custody(None, Some(RatchetTreeInviteCustodyState::Active))?
            .into_iter()
            .filter(|record| record.released_at != 0)
            .map(|record| record.blob_sha256)
            .collect();
        self.ratchet_tree_repair_failed_locators
            .retain(|sha, _| active_blobs.contains(sha));
        if active_blobs.is_empty() {
            return Ok(None);
        }

        let interval = self
            .runtime
            .ratchet_tree_custody_policy()
            .repair_check_interval_secs;
        let mut jitter_seed: Option<Vec<u8>> = None;
        let mut selected = None;
        for blob in self.runtime.list_outbound_ratchet_tree_blob_metadata(
            None,
            Some(OutboundRatchetTreeBlobState::Released),
        )? {
            if self
                .ratchet_tree_custody_in_flight
                .contains(&blob.blob_sha256)
                || !active_blobs.contains(&blob.blob_sha256)
                || !blob.available_until.is_some_and(|until| now < until)
            {
                continue;
            }
            let seed = if interval == 0 {
                &[][..]
            } else {
                if jitter_seed.is_none() {
                    jitter_seed = Some(self.custody_jitter_seed()?);
                }
                jitter_seed.as_deref().unwrap_or(&[])
            };
            if next_blob_repair_due_at(&blob, interval, seed).is_some_and(|due| now >= due) {
                selected = Some(blob);
                break;
            }
        }
        if let Some(meta) = selected
            && let Some(blob) = self.runtime.outbound_ratchet_tree_blob(&meta.blob_sha256)?
        {
            let available_until = blob.available_until.unwrap_or(0);
            let locators = if blob.repair_attempts > 0 {
                match self
                    .ratchet_tree_repair_failed_locators
                    .get(&blob.blob_sha256)
                {
                    Some((recorded_at, failed))
                        if now.saturating_sub(*recorded_at)
                            <= CUSTODY_REPAIR_FAILED_LOCATORS_TTL_SECS =>
                    {
                        let filtered: Vec<_> = blob
                            .locators
                            .iter()
                            .filter(|loc| failed.contains(loc))
                            .cloned()
                            .collect();
                        if filtered.is_empty() {
                            self.ratchet_tree_repair_failed_locators
                                .remove(&blob.blob_sha256);
                            blob.locators.clone()
                        } else {
                            filtered
                        }
                    }
                    Some(_) => {
                        self.ratchet_tree_repair_failed_locators
                            .remove(&blob.blob_sha256);
                        blob.locators.clone()
                    }
                    None => blob.locators.clone(),
                }
            } else {
                self.ratchet_tree_repair_failed_locators
                    .remove(&blob.blob_sha256);
                blob.locators.clone()
            };
            self.ratchet_tree_custody_in_flight.insert(blob.blob_sha256);
            return Ok(Some(RatchetTreeCustodyWork {
                blob_sha256: blob.blob_sha256,
                op: CustodyWorkOp::VerifyAndRepair {
                    blob_size: blob.blob_size,
                    available_until,
                    ciphertext: Bytes::copy_from_slice(&blob.ciphertext),
                    upload_secret_key: blob.upload_secret_key,
                    locators,
                    attempts: blob.repair_attempts,
                    transport: self.blossom_http_transport.clone(),
                },
            }));
        }

        Ok(None)
    }

    /// Commit the outcome of an off-worker [`RatchetTreeCustodyWork`] into
    /// SQLite storage and clear its in-flight reservation.
    pub(crate) fn finish_ratchet_tree_custody_work(
        &mut self,
        outcome: RatchetTreeCustodyOutcome,
    ) -> Result<(), AppError> {
        self.finish_ratchet_tree_custody_work_at(outcome, unix_now_seconds())
    }

    fn finish_ratchet_tree_custody_work_at(
        &mut self,
        outcome: RatchetTreeCustodyOutcome,
        now: u64,
    ) -> Result<(), AppError> {
        self.ratchet_tree_custody_in_flight
            .remove(&outcome.blob_sha256);
        match outcome.result {
            CustodyWorkResult::Deleted {
                remaining_locators,
                delete_attempts,
            } => {
                self.ratchet_tree_repair_failed_locators
                    .remove(&outcome.blob_sha256);
                let next_retry_at = (!remaining_locators.is_empty())
                    .then(|| now.saturating_add(custody_retry_backoff_secs(delete_attempts)));
                let purged = remaining_locators.is_empty();
                self.runtime.finish_or_retry_ratchet_tree_blob_delete(
                    &outcome.blob_sha256,
                    &remaining_locators,
                    delete_attempts,
                    next_retry_at,
                )?;
                if purged {
                    info!(
                        target: TRACE_TARGET,
                        method = "finish_ratchet_tree_custody_work",
                        "deleted condemned ratchet_tree blob from Blossom"
                    );
                }
            }
            CustodyWorkResult::Verified {
                attempts,
                failed_locators,
                all_ok,
                past_deadline,
            } => {
                if past_deadline {
                    self.ratchet_tree_repair_failed_locators
                        .remove(&outcome.blob_sha256);
                    let _ = self.runtime.reconcile_ratchet_tree_custody(now)?;
                } else if all_ok {
                    self.ratchet_tree_repair_failed_locators
                        .remove(&outcome.blob_sha256);
                    if let Err(err) = self
                        .runtime
                        .record_ratchet_tree_blob_verification(&outcome.blob_sha256, now)
                    {
                        warn!(
                            target: TRACE_TARGET,
                            method = "finish_ratchet_tree_custody_work",
                            error_kind = AppError::from(err).privacy_safe_kind(),
                            "failed to record ratchet_tree blob verification"
                        );
                    }
                } else {
                    let next_attempts = attempts.saturating_add(1);
                    let interval = self
                        .runtime
                        .ratchet_tree_custody_policy()
                        .repair_check_interval_secs;
                    let slot_attempt = next_attempts % CUSTODY_REPAIR_ATTEMPTS_PER_SLOT;
                    let is_quick_retry = interval == 0 || slot_attempt != 0;
                    let next_retry = if is_quick_retry {
                        let backoff_attempt = if interval == 0 {
                            next_attempts
                        } else {
                            slot_attempt
                        };
                        now.saturating_add(custody_retry_backoff_secs(backoff_attempt))
                    } else {
                        match self.custody_jitter_seed() {
                            Ok(seed) => jittered_repair_check_due_at(
                                &outcome.blob_sha256,
                                now,
                                interval,
                                &seed,
                            ),
                            Err(err) => {
                                warn!(
                                    target: TRACE_TARGET,
                                    method = "finish_ratchet_tree_custody_work",
                                    error_kind = err.privacy_safe_kind(),
                                    "failed to load custody jitter seed for repair retry; falling back to minimum interval"
                                );
                                now.saturating_add(interval)
                            }
                        }
                    };
                    if is_quick_retry && !failed_locators.is_empty() {
                        let full_check_at = self
                            .ratchet_tree_repair_failed_locators
                            .get(&outcome.blob_sha256)
                            .map_or(now, |(recorded_at, _)| *recorded_at);
                        self.ratchet_tree_repair_failed_locators
                            .insert(outcome.blob_sha256, (full_check_at, failed_locators));
                    } else {
                        self.ratchet_tree_repair_failed_locators
                            .remove(&outcome.blob_sha256);
                    }
                    if let Err(err) = self.runtime.schedule_ratchet_tree_blob_retry(
                        &outcome.blob_sha256,
                        next_attempts,
                        next_retry,
                    ) {
                        warn!(
                            target: TRACE_TARGET,
                            method = "finish_ratchet_tree_custody_work",
                            error_kind = AppError::from(err).privacy_safe_kind(),
                            "failed to schedule ratchet_tree blob repair retry"
                        );
                    }
                }
            }
        }
        self.note_ratchet_tree_custody_changed();
        Ok(())
    }

    /// Run custody reconciliation and all immediately due Blossom deletes and
    /// `HEAD` repair checks sequentially on this client (primarily for tests).
    #[cfg(test)]
    pub(crate) async fn run_ratchet_tree_custody_pass_now(&mut self) -> Result<usize, AppError> {
        self.run_ratchet_tree_custody_pass_at(unix_now_seconds())
            .await
    }

    #[cfg(test)]
    pub(crate) async fn run_ratchet_tree_custody_pass_at(
        &mut self,
        now: u64,
    ) -> Result<usize, AppError> {
        const MAX_CUSTODY_ITEMS_PER_PASS: usize = 64;
        let _ = self.runtime.reconcile_ratchet_tree_custody(now)?;
        let mut processed = 0usize;
        while processed < MAX_CUSTODY_ITEMS_PER_PASS {
            let Some(work) = self.prepare_ratchet_tree_custody_work_at(now)? else {
                break;
            };
            let outcome = work.run().await;
            self.finish_ratchet_tree_custody_work_at(outcome, now)?;
            processed += 1;
        }
        Ok(processed)
    }

    /// Durable sender-side expired invitation observations (`R12`, `#3516` PR 5).
    /// Filtered to groups visible to this host surface.
    pub fn expired_invitations(
        &self,
        group_id: Option<&GroupId>,
    ) -> Result<Vec<crate::AppExpiredInvitation>, AppError> {
        let resolved = group_id.map(|id| self.resolve_group_id(id)).transpose()?;
        let records = self
            .runtime
            .list_expired_ratchet_tree_invitations(resolved.as_ref())?;
        Ok(records
            .into_iter()
            .filter(|rec| self.host_may_see_group(&rec.group_id))
            .map(Into::into)
            .collect())
    }

    /// Dismiss one durable sender-side expired invitation notice (`R12`) if it
    /// is currently `Expired` and belongs to a host-visible group.
    pub fn dismiss_expired_invitation(&mut self, custody_id: &str) -> Result<(), AppError> {
        let Some(record) = self.runtime.ratchet_tree_invite_custody(custody_id)? else {
            return Err(AppError::from(marmot_session::SessionError::from(
                cgka_traits::EngineError::Storage(cgka_traits::StorageError::NotFound),
            )));
        };
        if record.state != RatchetTreeInviteCustodyState::Expired
            || !self.host_may_see_group(&record.group_id)
        {
            return Err(AppError::from(marmot_session::SessionError::from(
                cgka_traits::EngineError::Storage(cgka_traits::StorageError::NotFound),
            )));
        }
        Ok(self
            .runtime
            .dismiss_expired_ratchet_tree_invitation(custody_id)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cgka_traits::EpochId;
    use cgka_traits::ratchet_tree_reference::{
        RATCHET_TREE_CUSTODY_REPAIR_CHECK_INTERVAL_SECS, RATCHET_TREE_CUSTODY_RETENTION_SECS,
    };

    fn sample_meta(
        sha_byte: u8,
        uploaded_at: Option<u64>,
        last_verified_at: Option<u64>,
        available_until: Option<u64>,
        next_retry_at: Option<u64>,
    ) -> OutboundRatchetTreeBlobMetadata {
        OutboundRatchetTreeBlobMetadata {
            blob_sha256: [sha_byte; 32],
            blob_size: 128,
            group_id: GroupId::new(vec![0x11; 16]),
            source_epoch: EpochId(0),
            target_epoch: EpochId(1),
            origin_commit_id: None,
            locators: Vec::new(),
            attempted_locators: Vec::new(),
            state: OutboundRatchetTreeBlobState::Released,
            created_at: 1_700_000_000,
            uploaded_at,
            available_until,
            last_verified_at,
            repair_attempts: 0,
            delete_attempts: 0,
            next_retry_at,
            condemn_reason: None,
        }
    }

    #[test]
    fn repair_check_due_at_jitters_across_blobs_anchors_and_seeds() {
        let base = RATCHET_TREE_CUSTODY_REPAIR_CHECK_INTERVAL_SECS;
        assert_eq!(base, 7 * 24 * 60 * 60);
        let seed_a = [0x11u8; 16];
        let seed_b = [0x22u8; 16];
        let t0 = 1_700_000_000;

        let mut distinct_offsets = HashSet::new();
        for sha in 0u8..16 {
            let meta = sample_meta(
                sha,
                Some(t0),
                None,
                Some(t0 + RATCHET_TREE_CUSTODY_RETENTION_SECS),
                None,
            );
            let due = repair_check_due_at(&meta, base, &seed_a);
            assert!(
                due >= t0 + CUSTODY_EARLY_REPAIR_CHECK_MIN_SECS
                    && due <= t0 + CUSTODY_EARLY_REPAIR_CHECK_MAX_SECS,
                "first check must fall in early [2h, 8h] window (got +{}s)",
                due.saturating_sub(t0)
            );
            distinct_offsets.insert(due - t0);
        }
        assert!(
            distinct_offsets.len() > 8,
            "blobs uploaded together must spread across early jitter window"
        );

        let meta = sample_meta(
            0x5a,
            Some(t0),
            None,
            Some(t0 + RATCHET_TREE_CUSTODY_RETENTION_SECS),
            None,
        );
        let due_a = repair_check_due_at(&meta, base, &seed_a);
        let due_b = repair_check_due_at(&meta, base, &seed_b);
        assert_ne!(
            due_a, due_b,
            "distinct account store_epoch seeds must produce distinct schedules"
        );

        let after_first = sample_meta(
            0x5a,
            Some(t0),
            Some(due_a),
            Some(t0 + RATCHET_TREE_CUSTODY_RETENTION_SECS),
            None,
        );
        let due_second = repair_check_due_at(&after_first, base, &seed_a);
        assert!(due_second >= due_a + base && due_second <= due_a + base * 2);
        let after_second = sample_meta(
            0x5a,
            Some(t0),
            Some(due_second),
            Some(t0 + RATCHET_TREE_CUSTODY_RETENTION_SECS),
            None,
        );
        let due_third = repair_check_due_at(&after_second, base, &seed_a);
        assert!(due_third >= due_second + base && due_third <= due_second + base * 2);
        assert_ne!(
            due_second - due_a,
            due_third - due_second,
            "consecutive steady-state probes must re-jitter rather than repeating a fixed period"
        );

        // Short custom intervals (< 8h) keep [interval, 2 * interval] without delaying to the early window.
        let short_due = repair_check_due_at(&meta, 600, &seed_a);
        assert!(short_due >= t0 + 600 && short_due <= t0 + 1_200);

        // Retry backoff cannot fire earlier than `check_due`, and checks at/past `available_until` return `None`.
        let with_retry = sample_meta(
            0x5a,
            Some(t0),
            None,
            Some(t0 + RATCHET_TREE_CUSTODY_RETENTION_SECS),
            Some(due_a + 300),
        );
        assert_eq!(
            next_blob_repair_due_at(&with_retry, base, &seed_a),
            Some(due_a + 300)
        );
        let near_deadline = sample_meta(
            0x5a,
            Some(t0),
            Some(t0 + RATCHET_TREE_CUSTODY_RETENTION_SECS - 100),
            Some(t0 + RATCHET_TREE_CUSTODY_RETENTION_SECS),
            None,
        );
        assert_eq!(next_blob_repair_due_at(&near_deadline, base, &seed_a), None);

        // Zero interval override runs immediately before verification, then waits 1s.
        assert_eq!(repair_check_due_at(&meta, 0, &seed_a), 0);
        assert_eq!(repair_check_due_at(&after_first, 0, &seed_a), due_a + 1);
    }

    #[test]
    fn push_unique_allowed_endpoint_preserves_case_distinct_paths() {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        push_unique_allowed_endpoint(&mut out, &mut seen, "https://media.example/Trees", false);
        push_unique_allowed_endpoint(&mut out, &mut seen, "https://media.example/Trees/", false);
        push_unique_allowed_endpoint(&mut out, &mut seen, "https://MEDIA.example/trees", false);
        push_unique_allowed_endpoint(&mut out, &mut seen, "https://media.example/trees", false);
        assert_eq!(
            out,
            vec![
                "https://media.example/Trees".to_owned(),
                "https://media.example/trees".to_owned(),
            ],
            "canonical endpoints differing only in path case are distinct stores"
        );
    }
}

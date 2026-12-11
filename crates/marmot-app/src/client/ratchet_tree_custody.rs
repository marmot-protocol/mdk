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
    OutboundRatchetTreeBlob, OutboundRatchetTreeBlobState, RatchetTreeInviteCustodyState,
    RatchetTreeLocator,
};
use tracing::{info, warn};
use url::Url;

use super::AppClient;
use crate::media::{
    BlossomHttpTransport, RatchetTreeHeadStatus, blossom_upload_endpoint_allowed,
    delete_ratchet_tree_blob, head_ratchet_tree_blob, upload_ratchet_tree_blob,
};
use crate::{AppError, unix_now_seconds};

const TRACE_TARGET: &str = "marmot_app::client::ratchet_tree_custody";

/// Maximum Blossom upload endpoints tried/recorded per outbound ratchet-tree blob (`R5`).
pub(crate) const MAX_RATCHET_TREE_UPLOAD_ENDPOINTS: usize = 2;

const CUSTODY_RETRY_BASE_SECS: u64 = 15;
const CUSTODY_RETRY_MAX_SECS: u64 = 3600;
const ORPHAN_FOUNDING_RECONCILE_AGE_SECS: u64 = 600;

fn custody_retry_backoff_secs(attempt: u32) -> u64 {
    let shift = attempt.saturating_sub(1).min(8);
    CUSTODY_RETRY_BASE_SECS
        .saturating_mul(1_u64 << shift)
        .min(CUSTODY_RETRY_MAX_SECS)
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
    let key = trimmed.to_ascii_lowercase();
    if seen.insert(key) {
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
                        all_ok: false,
                        past_deadline: true,
                    }
                } else if locators.is_empty() {
                    CustodyWorkResult::Verified {
                        attempts,
                        all_ok: false,
                        past_deadline: false,
                    }
                } else {
                    let mut all_ok = true;
                    let mut past_deadline = false;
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
                                }
                            }
                        }
                    }
                    CustodyWorkResult::Verified {
                        attempts,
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

    /// Resolve up to two Blossom upload endpoints for an outbound ratchet-tree
    /// blob: group `default_blob_endpoints` (`blossom-v1`) if present and
    /// usable, otherwise the inviter's `new_group_media_endpoints` (`R5`).
    pub(crate) fn ratchet_tree_upload_endpoints(&self, group_id: Option<&GroupId>) -> Vec<String> {
        let allow_loopback = self.app.allow_loopback_blob_endpoints();
        let mut endpoints = Vec::with_capacity(MAX_RATCHET_TREE_UPLOAD_ENDPOINTS);
        let mut seen = HashSet::new();

        if let Some(group_id) = group_id
            && let Ok(policy) = self.encrypted_media_policy_for_group(group_id)
        {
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
        let mut next: Option<u64> = None;
        let mut consider = |ts: u64| {
            next = Some(match next {
                Some(current) => current.min(ts),
                None => ts,
            });
        };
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
                    let check_due = match blob.last_verified_at {
                        Some(verified_at) => {
                            verified_at.saturating_add(policy.repair_check_interval_secs.max(1))
                        }
                        None => 0,
                    };
                    consider(
                        blob.next_retry_at
                            .map_or(check_due, |retry| retry.max(check_due)),
                    );
                }
                OutboundRatchetTreeBlobState::Condemned => {
                    consider(blob.next_retry_at.unwrap_or(0));
                }
            }
        }
        if let Ok(custody) = self.runtime.list_ratchet_tree_invite_custody(None, None) {
            for record in custody {
                if record.released_at != 0
                    && matches!(
                        record.state,
                        cgka_traits::RatchetTreeInviteCustodyState::Active
                    )
                {
                    consider(record.available_until);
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
        if self.signing_out() {
            return Ok(None);
        }
        let now = unix_now_seconds();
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

        let interval = self
            .runtime
            .ratchet_tree_custody_policy()
            .repair_check_interval_secs
            .max(1);
        if let Some(meta) = self
            .runtime
            .list_outbound_ratchet_tree_blob_metadata(
                None,
                Some(OutboundRatchetTreeBlobState::Released),
            )?
            .into_iter()
            .find(|blob| {
                !self
                    .ratchet_tree_custody_in_flight
                    .contains(&blob.blob_sha256)
                    && blob.available_until.is_some_and(|until| now < until)
                    && blob.next_retry_at.is_none_or(|at| at <= now)
                    && blob
                        .last_verified_at
                        .is_none_or(|verified_at| now >= verified_at.saturating_add(interval))
            })
            && let Some(blob) = self.runtime.outbound_ratchet_tree_blob(&meta.blob_sha256)?
        {
            let available_until = blob.available_until.unwrap_or(0);
            self.ratchet_tree_custody_in_flight.insert(blob.blob_sha256);
            return Ok(Some(RatchetTreeCustodyWork {
                blob_sha256: blob.blob_sha256,
                op: CustodyWorkOp::VerifyAndRepair {
                    blob_size: blob.blob_size,
                    available_until,
                    ciphertext: Bytes::copy_from_slice(&blob.ciphertext),
                    upload_secret_key: blob.upload_secret_key,
                    locators: blob.locators.clone(),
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
        self.ratchet_tree_custody_in_flight
            .remove(&outcome.blob_sha256);
        let now = unix_now_seconds();
        match outcome.result {
            CustodyWorkResult::Deleted {
                remaining_locators,
                delete_attempts,
            } => {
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
                all_ok,
                past_deadline,
            } => {
                if past_deadline {
                    let _ = self.runtime.reconcile_ratchet_tree_custody(now)?;
                } else if all_ok {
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
                    let next_retry = now.saturating_add(custody_retry_backoff_secs(next_attempts));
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
        const MAX_CUSTODY_ITEMS_PER_PASS: usize = 64;
        let now = unix_now_seconds();
        let _ = self.runtime.reconcile_ratchet_tree_custody(now)?;
        let mut processed = 0usize;
        while processed < MAX_CUSTODY_ITEMS_PER_PASS {
            let Some(work) = self.prepare_ratchet_tree_custody_work()? else {
                break;
            };
            let outcome = work.run().await;
            self.finish_ratchet_tree_custody_work(outcome)?;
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

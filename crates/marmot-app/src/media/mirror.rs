//! Copies of an uploaded batch for the sender's deployment servers (mdk#4626).
//!
//! When the server that took an attachment is not one the deployment trusts,
//! same-deployment receivers fetch it automatically only from a copy on one
//! that is. The copies are best-effort and share one time budget per batch.
//! A small batch waits for them, so its message never overtakes them. A batch
//! of larger files is sent at once and copied in the background (mdk#5255); a
//! receiver that finds no copy yet looks again.
use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use super::blossom::{self, BlossomHttpTransport, FileUploadBody, UploadRules};
use super::file_transfer::{MediaFileTransferControl, MediaFileTransferPhase};
use crate::AppError;
use crate::runtime::account_worker::WorkerTaskScope;

/// Ciphertext bytes a batch may still have to copy and wait for it: photos and
/// voice notes, which a working server takes within seconds.
pub(crate) const FOREGROUND_MIRROR_MAX_BYTES: u64 = 8 * 1024 * 1024;

/// Shared best-effort mirror budget across all attachments in one upload batch.
///
/// Keeps total mirror time strictly bounded (under
/// [`blossom::BEST_EFFORT_MIRROR_BATCH_BUDGET`]) and skips any mirror server
/// that already failed or timed out for an earlier attachment in the batch.
pub(crate) struct BatchMirrorBudget {
    remaining: Duration,
    failed_keys: HashSet<String>,
}

impl BatchMirrorBudget {
    pub(crate) fn new() -> Self {
        Self {
            remaining: blossom::BEST_EFFORT_MIRROR_BATCH_BUDGET,
            failed_keys: HashSet::new(),
        }
    }

    pub(crate) fn attempt_deadline(
        &self,
        body_len: u64,
        remaining_candidates: usize,
    ) -> Option<Duration> {
        if self.remaining.is_zero() || remaining_candidates == 0 {
            return None;
        }
        let fair_share = if remaining_candidates > 1 {
            self.remaining
                .checked_div(remaining_candidates as u32)
                .unwrap_or(self.remaining)
        } else {
            self.remaining
        };
        let deadline = blossom::best_effort_mirror_attempt_timeout(body_len).min(fair_share);
        (!deadline.is_zero()).then_some(deadline)
    }

    pub(crate) fn consume(&mut self, elapsed: Duration) {
        self.remaining = self.remaining.saturating_sub(elapsed);
    }

    fn mark_failed(&mut self, canonical_key: String) {
        self.failed_keys.insert(canonical_key);
    }
}

/// A server to copy to.
struct MirrorServer {
    url: String,
    canonical_key: String,
}

/// Untried deployment trusted servers to mirror to after `winning_server`
/// succeeded. Returns empty when `winning_server` is already in
/// `mirror_trusted` (zero double-upload) or when every trusted server was
/// already tried during primary failover.
fn mirror_servers(
    winning_server: &str,
    tried_keys: &HashSet<String>,
    mirror_trusted: &[String],
    allow_loopback_http: bool,
) -> Vec<MirrorServer> {
    let winning_key =
        blossom::canonical_group_blossom_upload_url(winning_server, allow_loopback_http);
    let mut seen = HashSet::new();
    let mut servers = Vec::new();
    for url in mirror_trusted {
        let Some(canonical_key) =
            blossom::canonical_deployment_blossom_mirror_upload_url(url, allow_loopback_http)
        else {
            continue;
        };
        if winning_key.as_ref() == Some(&canonical_key) {
            return Vec::new();
        }
        if !tried_keys.contains(&canonical_key) && seen.insert(canonical_key.clone()) {
            servers.push(MirrorServer {
                url: url.clone(),
                canonical_key,
            });
        }
    }
    servers
}

#[cfg(test)]
pub(crate) fn mirror_candidates_for_winning_server(
    winning_server: &str,
    tried_keys: &HashSet<String>,
    mirror_trusted: &[String],
    allow_loopback_http: bool,
) -> Vec<String> {
    mirror_servers(
        winning_server,
        tried_keys,
        mirror_trusted,
        allow_loopback_http,
    )
    .into_iter()
    .map(|server| server.url)
    .collect()
}

/// One uploaded ciphertext to copy, under the key that uploaded it.
struct MirrorJob {
    servers: Vec<MirrorServer>,
    body: FileUploadBody,
    upload_keys: nostr::prelude::Keys,
}

/// The copies one uploaded batch still owes.
pub(crate) struct MirrorBatch {
    jobs: Vec<MirrorJob>,
    transport: BlossomHttpTransport,
    rules: UploadRules,
    allow_loopback_http: bool,
    audit: Option<super::audit::AttachmentAuditRecorder>,
}

impl MirrorBatch {
    pub(crate) fn new(
        transport: &BlossomHttpTransport,
        rules: UploadRules,
        allow_loopback_http: bool,
        audit: Option<super::audit::AttachmentAuditRecorder>,
    ) -> Self {
        Self {
            jobs: Vec::new(),
            transport: transport.clone(),
            rules,
            allow_loopback_http,
            audit,
        }
    }

    /// Adds the ciphertext `winning_server` took, unless it needs no copy.
    /// `body` is opened only when it does; one that can't be is not copied.
    pub(crate) async fn push(
        &mut self,
        winning_server: &str,
        tried_keys: &HashSet<String>,
        mirror_trusted: &[String],
        upload_keys: nostr::prelude::Keys,
        body: impl Future<Output = Result<FileUploadBody, AppError>>,
    ) {
        let servers = mirror_servers(
            winning_server,
            tried_keys,
            mirror_trusted,
            self.allow_loopback_http,
        );
        if servers.is_empty() {
            return;
        }
        match body.await {
            Ok(body) => self.jobs.push(MirrorJob {
                servers,
                body,
                upload_keys,
            }),
            Err(_) => warn_not_mirrored(0),
        }
    }

    /// Copies a small batch before it returns, or leaves a larger one of files
    /// to a background task on `tasks`, which ends with the account worker.
    /// While too many batches are being copied, a larger one waits here as
    /// well. So does a payload handed over as bytes: it would stay in memory,
    /// and a one-shot command ends right after its send.
    ///
    /// The host's cancellation of a copy it waits for fails the upload; a
    /// failed copy does not. The returned guard stops a background copy
    /// unless it is let go.
    pub(crate) async fn settle(
        self,
        control: Arc<MediaFileTransferControl>,
        tasks: &WorkerTaskScope,
    ) -> Result<Option<BackgroundMirror>, AppError> {
        let bytes = self
            .jobs
            .iter()
            .fold(0_u64, |sum, job| sum.saturating_add(job.body.len));
        if self.rules == UploadRules::File
            && bytes > FOREGROUND_MIRROR_MAX_BYTES
            && let Some(slot) = self.transport.background_mirror_slot()
        {
            let stop = Arc::new(MediaFileTransferControl::default());
            let released = Arc::new(AtomicBool::new(false));
            let (copying, ended, released_task, host_control) =
                (stop.clone(), tasks.token(), released.clone(), control);
            tasks.spawn(async move {
                let _slot = slot;
                let mut run = std::pin::pin!(self.run(&copying));
                let cancelled = tokio::select! {
                    _ = &mut run => false,
                    () = ended.cancelled() => true,
                    () = async {
                        host_control.cancelled().await;
                        if released_task.load(Ordering::Acquire) {
                            std::future::pending::<()>().await;
                        }
                    } => true,
                };
                if cancelled {
                    // Propagate shutdown/host cancellation through the mirror's
                    // transfer control instead of dropping `run` mid-flight so
                    // an already-started PUT aborts immediately and still
                    // records its `cancelled` audit row before exiting.
                    copying.cancel();
                    let _ = run.await;
                }
            });
            return Ok(Some(BackgroundMirror(Some((stop, released)))));
        }
        let started = std::time::Instant::now();
        let payload_bytes = self.jobs.first().map(|job| job.body.len);
        let audit = self.audit.clone();
        let ended = tasks.token();
        let mut run = std::pin::pin!(self.run(&control));
        let recorded_cancelled = tokio::select! {
            recorded = &mut run => recorded,
            () = ended.cancelled() => {
                control.cancel();
                run.await
            }
        };
        if let Err(err) = control.check() {
            if !recorded_cancelled && let Some(audit) = &audit {
                audit.record_upload_error(
                    None,
                    Some(marmot_forensics::AttachmentUploadStage::Verify),
                    &err,
                    payload_bytes,
                    started,
                );
            }
            return Err(err);
        }
        Ok(None)
    }

    /// Copies each ciphertext to the first of its servers that takes it.
    ///
    /// Returns `true` when cancellation aborted an attempted mirror PUT and
    /// already recorded its `cancelled` audit row so the caller does not
    /// emit a duplicate `Verify`/`Cancelled` row.
    async fn run(self, control: &Arc<MediaFileTransferControl>) -> bool {
        let mut budget = BatchMirrorBudget::new();
        for job in self.jobs {
            if control.is_cancelled() {
                return false;
            }
            let servers = job
                .servers
                .into_iter()
                .filter(|server| !budget.failed_keys.contains(&server.canonical_key))
                .collect::<Vec<_>>();
            let candidates = servers.len();
            let (mut attempted, mut mirrored) = (0_usize, false);
            let mut attempt = 0;
            for server in servers {
                if control.is_cancelled() {
                    return false;
                }
                let Some(deadline) = budget.attempt_deadline(job.body.len, candidates - attempted)
                else {
                    break;
                };
                attempted += 1;
                attempt += 1;
                let step = control.begin(MediaFileTransferPhase::Mirroring, job.body.len, attempt);
                let started = tokio::time::Instant::now();
                let attempt_started = std::time::Instant::now();
                let outcome = blossom::upload_blossom_file_mirror(
                    &server.url,
                    &job.body,
                    &job.upload_keys,
                    &self.transport,
                    control.clone(),
                    step,
                    self.rules,
                    deadline,
                )
                .await;
                budget.consume(started.elapsed());
                match outcome {
                    Ok(success) => {
                        if let Some(audit) = &self.audit {
                            audit.record_upload(super::audit::UploadAuditOutcome {
                                endpoint_url: Some(server.url.as_str()),
                                stage: marmot_forensics::AttachmentUploadStage::Verify,
                                outcome: marmot_forensics::AttachmentUploadStatus::Succeeded,
                                failure_category: None,
                                http_status: Some(success.status),
                                payload_bytes: Some(job.body.len),
                                duration_ms: super::audit::elapsed_ms(attempt_started),
                            });
                        }
                        mirrored = true;
                        break;
                    }
                    Err(failure) => {
                        if let Some(audit) = &self.audit {
                            audit.record_upload(super::audit::UploadAuditOutcome {
                                endpoint_url: Some(server.url.as_str()),
                                stage: failure.stage,
                                outcome: marmot_forensics::AttachmentUploadStatus::Failed,
                                failure_category: Some(failure.category),
                                http_status: failure.status,
                                payload_bytes: Some(job.body.len),
                                duration_ms: super::audit::elapsed_ms(attempt_started),
                            });
                        }
                        if control.is_cancelled() {
                            return failure.category
                                == marmot_forensics::AttachmentFailureCategory::Cancelled
                                && self.audit.is_some();
                        }
                        budget.mark_failed(server.canonical_key);
                    }
                }
            }
            if !mirrored && attempted > 0 && !control.is_cancelled() {
                warn_not_mirrored(attempted);
            }
        }
        false
    }
}

fn warn_not_mirrored(attempted: usize) {
    tracing::warn!(
        target: "marmot_app::media",
        method = "mirror_media_to_trusted_servers",
        attempted,
        "best-effort deployment media mirror failed; continuing with primary upload"
    );
}

/// A batch being copied in the background. Dropping it stops the copy, as when
/// the upload it belongs to is cancelled or fails before its references are
/// handed on, or is made again.
#[must_use]
pub(crate) struct BackgroundMirror(Option<(Arc<MediaFileTransferControl>, Arc<AtomicBool>)>);

impl BackgroundMirror {
    #[cfg(test)]
    pub(crate) fn from_control_for_test(stop: Arc<MediaFileTransferControl>) -> Self {
        Self(Some((stop, Arc::new(AtomicBool::new(false)))))
    }

    /// Stops observing the host's cancellation token immediately before the
    /// final pre-admission cancellation check so a later cancel cannot stop the
    /// copy of an admitted send, while keeping the drop guard armed so a
    /// cancelled check or definite pre-admission error still cancels the copy.
    pub(crate) fn detach_host_cancel(&self) {
        if let Some((_, released)) = &self.0 {
            released.store(true, Ordering::Release);
        }
    }

    /// Lets the copy finish on its own: a message carries its references, or
    /// may.
    pub(crate) fn let_go(mut self) {
        if let Some((_, released)) = self.0.take() {
            released.store(true, Ordering::Release);
        }
    }
}

impl Drop for BackgroundMirror {
    fn drop(&mut self) {
        if let Some((stop, _)) = &self.0 {
            stop.cancel();
        }
    }
}

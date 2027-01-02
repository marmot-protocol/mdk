//! Privacy-safe v5 forensic audit helpers for encrypted-media uploads and
//! downloads (`marmot-protocol/mdk#4093`).
//!
//! Every emitted field is either a normalized Blossom base URL (hashed into
//! `endpoint_ref` by `marmot-forensics`), a closed-vocabulary enum, a coarse
//! byte-size bucket, a retry count, or a millisecond duration. Filenames, MIME
//! types, keys, plaintext, query tokens, and blob paths never cross this seam.

use std::sync::{Arc, Mutex as StdMutex};

use cgka_traits::storage::StorageError;
use marmot_forensics::{
    AttachmentByteSizeBucket, AttachmentDownloadStatus, AttachmentFailureCategory,
    AttachmentUploadStage, AttachmentUploadStatus, AuditEventKind, AuditRecord, ForensicRecorder,
    HttpStatusClass, SharedRecorder,
};
use url::Url;

use super::AttachmentDownloadFailure;
use crate::AppError;

pub(crate) fn elapsed_ms(started: std::time::Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Privacy-safe fields recorded for one attachment upload stage or attempt.
#[derive(Clone, Copy, Debug)]
pub(crate) struct UploadAuditOutcome<'a> {
    pub(crate) endpoint_url: Option<&'a str>,
    pub(crate) stage: AttachmentUploadStage,
    pub(crate) outcome: AttachmentUploadStatus,
    pub(crate) failure_category: Option<AttachmentFailureCategory>,
    pub(crate) http_status: Option<u16>,
    pub(crate) payload_bytes: Option<u64>,
    pub(crate) duration_ms: u64,
}

/// Upper bound on media audit rows buffered while an account worker is
/// reconnecting with uninterrupted v5 consent.
const MAX_RECONNECT_BUFFERED_AUDIT_ROWS: usize = 1024;

/// Buffered reconnect media audit rows paired with the consent generation that
/// was active when reconnect began. Shutdown flushes must verify this
/// generation is still active before opening a writer.
pub(crate) struct PendingMediaAuditFlush {
    pub(crate) records: Vec<AuditRecord>,
    pub(crate) consent_generation: u64,
}

enum MediaAuditSinkState {
    /// Audit logging is disabled or the worker has shut down; writes drop
    /// immediately without buffering.
    Disabled,
    /// A live `AppClient` owns this `SharedRecorder`. Writes go directly to it
    /// without buffering, fenced by `opt_out_generation` so a persisted
    /// opt-out stops writes immediately even before `ApplyAuditLogSetting`
    /// reaches the worker.
    Active {
        recorder: SharedRecorder,
        opt_out_generation: u64,
    },
    /// The previous client's recorder was closed for reconnect while v5 audit
    /// logging was active at `consent_generation`. Surviving off-worker media
    /// tasks buffer rows here only while `consent_generation` remains valid
    /// (uninterrupted consent with no opt-out) until the replacement client
    /// attaches or shutdown flushes/discards them.
    Reconnecting {
        pending: Vec<AuditRecord>,
        consent_generation: u64,
    },
}

/// Worker-owned bridge between off-worker media tasks (uploads, detached
/// mirrors, epoch re-uploads, retained-copy reuse, and storage publication)
/// and the account worker's current [`SharedRecorder`].
#[derive(Clone)]
pub(crate) struct MediaAuditSink {
    state: Arc<StdMutex<MediaAuditSinkState>>,
    consent: Arc<crate::audit_log::AuditConsentTracker>,
}

impl MediaAuditSink {
    pub(crate) fn live(
        recorder: SharedRecorder,
        consent: Arc<crate::audit_log::AuditConsentTracker>,
    ) -> Self {
        let (opt_out_generation, enabled) = consent.snapshot();
        let state = if enabled && recorder.records_v5() {
            MediaAuditSinkState::Active {
                recorder,
                opt_out_generation,
            }
        } else {
            MediaAuditSinkState::Disabled
        };
        Self {
            state: Arc::new(StdMutex::new(state)),
            consent,
        }
    }

    pub(crate) fn disabled_with_consent(
        consent: Arc<crate::audit_log::AuditConsentTracker>,
    ) -> Self {
        Self {
            state: Arc::new(StdMutex::new(MediaAuditSinkState::Disabled)),
            consent,
        }
    }

    pub(crate) fn standalone(recorder: SharedRecorder) -> Self {
        let consent = Arc::new(crate::audit_log::AuditConsentTracker::enabled_standalone());
        let (opt_out_generation, _) = consent.snapshot();
        Self {
            state: Arc::new(StdMutex::new(MediaAuditSinkState::Active {
                recorder,
                opt_out_generation,
            })),
            consent,
        }
    }

    #[cfg(test)]
    pub(crate) fn disabled() -> Self {
        Self::disabled_with_consent(Arc::new(crate::audit_log::AuditConsentTracker::new()))
    }

    /// Refresh the active recorder and consent generation after an in-place
    /// `ApplyAuditLogSetting` sync or initial worker open on the account
    /// worker.
    pub(crate) fn sync_active(&self, recorder: SharedRecorder) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (opt_out_generation, enabled) = self.consent.snapshot();
        *guard = if enabled && recorder.records_v5() {
            MediaAuditSinkState::Active {
                recorder,
                opt_out_generation,
            }
        } else {
            MediaAuditSinkState::Disabled
        };
    }

    /// Returns `true` when either the active recorder accepts v5 rows under an
    /// unbroken enabled consent generation or the worker is reconnecting under
    /// uninterrupted v5 consent.
    pub(crate) fn is_accepting_v5(&self) -> bool {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &*guard {
            MediaAuditSinkState::Disabled => false,
            MediaAuditSinkState::Active {
                recorder,
                opt_out_generation,
            } => recorder.records_v5() && self.consent.is_valid_for_generation(*opt_out_generation),
            MediaAuditSinkState::Reconnecting {
                consent_generation, ..
            } => self.consent.is_valid_for_generation(*consent_generation),
        }
    }

    /// Deliver `record` to the active v5 recorder, or buffer it while
    /// reconnecting under uninterrupted consent. Never buffers while `Active`
    /// (disabled in place) or `Disabled`, and immediately drops rows if an
    /// opt-out cleared `enabled` or advanced `opt_out_generation`.
    pub(crate) fn record(&self, record: AuditRecord) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &mut *guard {
            MediaAuditSinkState::Disabled => {}
            MediaAuditSinkState::Active {
                recorder,
                opt_out_generation,
            } => {
                if recorder.records_v5()
                    && self.consent.is_valid_for_generation(*opt_out_generation)
                {
                    recorder.record(record);
                }
            }
            MediaAuditSinkState::Reconnecting {
                pending,
                consent_generation,
            } => {
                if !self.consent.is_valid_for_generation(*consent_generation) {
                    *guard = MediaAuditSinkState::Disabled;
                    return;
                }
                if pending.len() < MAX_RECONNECT_BUFFERED_AUDIT_ROWS {
                    pending.push(record);
                }
            }
        }
    }

    /// Atomically close the active client's audit recorder for reconnect and
    /// enter the bounded reconnect buffer only if v5 recording was active and
    /// consent remained uninterrupted across the close.
    pub(crate) fn begin_reconnect(&self, close_recorder: impl FnOnce() -> bool) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (consent_generation, enabled_before) = self.consent.snapshot();
        let was_v5 = close_recorder();
        *guard =
            if was_v5 && enabled_before && self.consent.is_valid_for_generation(consent_generation)
            {
                MediaAuditSinkState::Reconnecting {
                    pending: Vec::new(),
                    consent_generation,
                }
            } else {
                MediaAuditSinkState::Disabled
            };
    }

    /// Attach the replacement client's recorder after reconnect.
    ///
    /// Flushes any rows buffered during reconnect into `recorder` only if
    /// `recorder` accepts v5 rows AND consent was never disabled since
    /// `begin_reconnect`; otherwise discards them. Transitions to `Active`
    /// only when consent is enabled and `recorder.records_v5()`; otherwise
    /// drops `recorder` and transitions to `Disabled` (future in-place opt-in
    /// re-attaches via [`Self::sync_active`]).
    pub(crate) fn finish_reconnect(&self, recorder: SharedRecorder) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (opt_out_generation, enabled) = self.consent.snapshot();
        let next_state = if enabled && recorder.records_v5() {
            MediaAuditSinkState::Active {
                recorder,
                opt_out_generation,
            }
        } else {
            MediaAuditSinkState::Disabled
        };
        let previous = std::mem::replace(&mut *guard, next_state);
        if let MediaAuditSinkState::Reconnecting {
            pending,
            consent_generation,
        } = previous
            && self.consent.is_valid_for_generation(consent_generation)
            && let MediaAuditSinkState::Active {
                recorder: active, ..
            } = &*guard
            && active.records_v5()
        {
            for record in pending {
                active.record(record);
            }
        }
    }

    /// Discard any buffered reconnect rows and switch to `Disabled` (for
    /// example when an intermediate reopen attempt observes opt-out).
    pub(crate) fn disable(&self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = MediaAuditSinkState::Disabled;
    }

    /// Drain any rows still buffered from an interrupted reconnect under
    /// uninterrupted consent and disable the sink for worker teardown.
    pub(crate) fn take_pending_on_shutdown(&self) -> Option<PendingMediaAuditFlush> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match std::mem::replace(&mut *guard, MediaAuditSinkState::Disabled) {
            MediaAuditSinkState::Reconnecting {
                pending,
                consent_generation,
            } if !pending.is_empty()
                && self.consent.is_valid_for_generation(consent_generation) =>
            {
                Some(PendingMediaAuditFlush {
                    records: pending,
                    consent_generation,
                })
            }
            MediaAuditSinkState::Reconnecting { .. }
            | MediaAuditSinkState::Disabled
            | MediaAuditSinkState::Active { .. } => None,
        }
    }
}

impl From<SharedRecorder> for MediaAuditSink {
    fn from(recorder: SharedRecorder) -> Self {
        Self::standalone(recorder)
    }
}

/// Shared handle to an account's opt-in forensic recorder scoped to one group
/// (or unscoped when a pre-claim row has a corrupt group identifier).
///
/// Constructed only when `sink.is_accepting_v5()` is `true`; disabled recorders
/// (`NoopRecorder`) yield `None` so hot paths allocate and hash nothing.
#[derive(Clone)]
pub(crate) struct AttachmentAuditRecorder {
    sink: MediaAuditSink,
    group_id_hex: Option<String>,
}

impl AttachmentAuditRecorder {
    pub(crate) fn new(sink: impl Into<MediaAuditSink>, group_id_hex: String) -> Option<Self> {
        Self::new_optional(sink, Some(group_id_hex))
    }

    pub(crate) fn new_optional(
        sink: impl Into<MediaAuditSink>,
        group_id_hex: Option<String>,
    ) -> Option<Self> {
        let sink = sink.into();
        sink.is_accepting_v5()
            .then_some(Self { sink, group_id_hex })
    }

    pub(crate) fn record_upload(&self, params: UploadAuditOutcome<'_>) {
        if !self.sink.is_accepting_v5() {
            return;
        }
        let endpoint_url = if params.stage == AttachmentUploadStage::Encrypt {
            None
        } else {
            params
                .endpoint_url
                .and_then(normalized_blossom_endpoint_url)
        };
        let failure_category = match params.outcome {
            AttachmentUploadStatus::Succeeded => None,
            AttachmentUploadStatus::Failed => Some(
                params
                    .failure_category
                    .unwrap_or(AttachmentFailureCategory::Other),
            ),
        };
        let http_status_class = if matches!(
            params.stage,
            AttachmentUploadStage::Http | AttachmentUploadStage::Verify
        ) {
            params.http_status.and_then(HttpStatusClass::from_status)
        } else {
            None
        };
        self.sink.record(AuditRecord::new(
            self.group_id_hex.clone(),
            AuditEventKind::AttachmentUploadOutcome {
                endpoint_url,
                stage: params.stage,
                outcome: params.outcome,
                failure_category,
                http_status_class,
                byte_size_bucket: AttachmentByteSizeBucket::from_opt_bytes(params.payload_bytes),
                duration_ms: params.duration_ms,
            },
        ));
    }

    pub(crate) fn record_upload_error(
        &self,
        endpoint_url: Option<&str>,
        stage: Option<AttachmentUploadStage>,
        error: &AppError,
        payload_bytes: Option<u64>,
        started: std::time::Instant,
    ) {
        self.record_upload_error_with_duration(
            endpoint_url,
            stage,
            error,
            payload_bytes,
            elapsed_ms(started),
        );
    }

    pub(crate) fn record_upload_error_with_duration(
        &self,
        endpoint_url: Option<&str>,
        stage: Option<AttachmentUploadStage>,
        error: &AppError,
        payload_bytes: Option<u64>,
        duration_ms: u64,
    ) {
        let (inferred_stage, category) = classify_upload_error(error);
        self.record_upload(UploadAuditOutcome {
            endpoint_url,
            stage: stage.unwrap_or(inferred_stage),
            outcome: AttachmentUploadStatus::Failed,
            failure_category: Some(category),
            http_status: None,
            payload_bytes,
            duration_ms,
        });
    }

    pub(crate) fn record_download(
        &self,
        endpoint_url: Option<String>,
        outcome: AttachmentDownloadStatus,
        failure_category: Option<AttachmentFailureCategory>,
        http_status: Option<u16>,
        retry_count: u64,
        duration_ms: u64,
    ) {
        if !self.sink.is_accepting_v5() {
            return;
        }
        let endpoint_url = endpoint_url.and_then(|url| normalized_blossom_endpoint_url(&url));
        let failure_category = match outcome {
            AttachmentDownloadStatus::Completed => None,
            AttachmentDownloadStatus::RetryableFailure
            | AttachmentDownloadStatus::TerminalFailure
            | AttachmentDownloadStatus::Blocked => {
                Some(failure_category.unwrap_or(AttachmentFailureCategory::Other))
            }
        };
        let http_status_class = http_status
            .and_then(HttpStatusClass::from_status)
            .filter(|c| {
                outcome != AttachmentDownloadStatus::Completed || *c == HttpStatusClass::Status2xx
            });
        self.sink.record(AuditRecord::new(
            self.group_id_hex.clone(),
            AuditEventKind::AttachmentDownloadOutcome {
                endpoint_url,
                outcome,
                failure_category,
                http_status_class,
                retry_count,
                duration_ms,
            },
        ));
    }
}

/// Per-attempt endpoint, HTTP status, and failure-category observation
/// populated during an attachment download so settlement (or cancellation)
/// records the exact server and stage without changing public error types.
#[derive(Clone, Debug, Default)]
pub(crate) struct AttachmentEndpointOutcome {
    pub(crate) endpoint_url: Option<String>,
    pub(crate) http_status: Option<u16>,
    pub(crate) failure_category: Option<AttachmentFailureCategory>,
}

impl AttachmentEndpointOutcome {
    /// Returns the explicit observed failure category, or falls back to
    /// classifying a non-2xx observed HTTP status when no explicit category was
    /// recorded.
    pub(crate) fn effective_failure_category(&self) -> Option<AttachmentFailureCategory> {
        self.failure_category.or_else(|| {
            self.http_status
                .filter(|status| !(200..300).contains(status))
                .map(classify_http_status_failure)
        })
    }
}

pub(crate) type DownloadObservationHandle = Arc<StdMutex<AttachmentEndpointOutcome>>;

pub(crate) fn new_download_observation(
    _recorder: &SharedRecorder,
) -> Option<DownloadObservationHandle> {
    // Allocate unconditionally so enabling audit logging mid-transfer still
    // records accurate endpoint, HTTP status, and failure category at
    // settlement rather than falling back to `PolicyBlocked` / `Other`.
    Some(Arc::new(
        StdMutex::new(AttachmentEndpointOutcome::default()),
    ))
}

pub(crate) fn new_candidate_download_observation(
    parent: Option<&DownloadObservationHandle>,
) -> Option<DownloadObservationHandle> {
    parent.map(|_| Arc::new(StdMutex::new(AttachmentEndpointOutcome::default())))
}

pub(crate) fn replace_download_observation(
    target: Option<&DownloadObservationHandle>,
    outcome: AttachmentEndpointOutcome,
) {
    let Some(target) = target else {
        return;
    };
    let mut guard = target
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *guard = outcome;
}

/// Ensures a candidate's observation carries an explicit failure category
/// classified from THAT candidate's own failure before errors are combined
/// across locators.
pub(crate) fn ensure_download_failure_category(
    observation: Option<&DownloadObservationHandle>,
    failure: &AttachmentDownloadFailure,
) {
    let Some(observation) = observation else {
        return;
    };
    let mut guard = observation
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if guard.effective_failure_category().is_none() {
        guard.failure_category = Some(classify_download_failure(failure, None));
    }
}

/// Per-candidate failure class used to select an order-independent aggregate
/// download observation across multiple locators.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CandidateFailureKind {
    Retryable,
    SizeLimit,
    Integrity,
    NotFound,
    Terminal,
    PolicyRefusal,
}

/// Recorded outcome of one locator attempt inside a multi-locator download.
#[derive(Clone, Debug)]
pub(crate) struct CandidateDownloadObservation {
    pub(crate) kind: CandidateFailureKind,
    pub(crate) outcome: AttachmentEndpointOutcome,
}

/// Selects an order-independent observation matching the aggregate download
/// outcome's deciding cause(s):
/// - If exactly one candidate matches `filter`, keeps its endpoint, HTTP status,
///   and category together.
/// - If multiple candidates match, preserves only fields that agree across all
///   matching candidates (omitting ambiguous endpoint/status and using
///   `Other` when matching categories disagree).
pub(crate) fn select_aggregate_observation(
    candidates: &[CandidateDownloadObservation],
    filter: impl Fn(CandidateFailureKind) -> bool,
    fallback_category: AttachmentFailureCategory,
) -> AttachmentEndpointOutcome {
    let matching: Vec<&AttachmentEndpointOutcome> = candidates
        .iter()
        .filter(|candidate| filter(candidate.kind))
        .map(|candidate| &candidate.outcome)
        .collect();
    match matching.as_slice() {
        [] => AttachmentEndpointOutcome {
            endpoint_url: None,
            http_status: None,
            failure_category: Some(fallback_category),
        },
        [single] => AttachmentEndpointOutcome {
            endpoint_url: single.endpoint_url.clone(),
            http_status: single.http_status,
            failure_category: single
                .effective_failure_category()
                .or(Some(fallback_category)),
        },
        [first, rest @ ..] => {
            let endpoint_url = first
                .endpoint_url
                .as_ref()
                .filter(|ep| rest.iter().all(|o| o.endpoint_url.as_ref() == Some(*ep)))
                .cloned();
            let first_class = first.http_status.and_then(HttpStatusClass::from_status);
            let http_status = first.http_status.filter(|_| {
                first_class.is_some()
                    && rest.iter().all(|o| {
                        o.http_status.and_then(HttpStatusClass::from_status) == first_class
                    })
            });
            let first_cat = first.effective_failure_category();
            let failure_category = Some(
                first_cat
                    .filter(|cat| {
                        rest.iter()
                            .all(|o| o.effective_failure_category() == Some(*cat))
                    })
                    .unwrap_or(AttachmentFailureCategory::Other),
            );
            AttachmentEndpointOutcome {
                endpoint_url,
                http_status,
                failure_category,
            }
        }
    }
}

pub(crate) fn record_download_endpoint(observation: Option<&DownloadObservationHandle>, url: &str) {
    let Some(observation) = observation else {
        return;
    };
    let normalized = normalized_blossom_endpoint_url(url);
    let mut guard = observation
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.endpoint_url = normalized;
    guard.http_status = None;
    guard.failure_category = None;
}

pub(crate) fn record_download_http_status(
    observation: Option<&DownloadObservationHandle>,
    status: u16,
) {
    let Some(observation) = observation else {
        return;
    };
    let mut guard = observation
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.http_status = Some(status);
    guard.failure_category = None;
}

/// Clears any prior HTTP status and failure category before an in-place retry,
/// redirect hop, or range restart while preserving the selected Blossom server
/// endpoint so a stale `5xx` or `3xx` cannot pair with a later transport error
/// and redirects never overwrite the audited server origin.
pub(crate) fn clear_download_attempt_outcome(observation: Option<&DownloadObservationHandle>) {
    let Some(observation) = observation else {
        return;
    };
    let mut guard = observation
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.http_status = None;
    guard.failure_category = None;
}

pub(crate) fn record_download_failure_category(
    observation: Option<&DownloadObservationHandle>,
    category: AttachmentFailureCategory,
) {
    let Some(observation) = observation else {
        return;
    };
    let mut guard = observation
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.failure_category = Some(category);
}

pub(crate) fn record_download_failure_category_if_unset(
    observation: Option<&DownloadObservationHandle>,
    category: AttachmentFailureCategory,
) {
    let Some(observation) = observation else {
        return;
    };
    let mut guard = observation
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if guard.failure_category.is_none() {
        guard.failure_category = Some(category);
    }
}

pub(crate) fn classify_reqwest_error(error: &reqwest::Error) -> AttachmentFailureCategory {
    if error.is_timeout() {
        return AttachmentFailureCategory::Timeout;
    }
    if error.is_connect() {
        return AttachmentFailureCategory::Connect;
    }
    // `reqwest::Response::chunk` wraps mid-body socket resets (`ECONNRESET`,
    // `ConnectionAborted`, `BrokenPipe`, etc.) under `is_decode()`. Walk the
    // error source chain for an underlying `std::io::Error` before falling
    // back to `InvalidResponse` so mid-transfer socket resets classify as
    // `Connect`, while a clean server truncation (`UnexpectedEof`) stays
    // `InvalidResponse`.
    let mut source = std::error::Error::source(error);
    while let Some(err) = source {
        if let Some(io_err) = err.downcast_ref::<std::io::Error>() {
            return match io_err.kind() {
                std::io::ErrorKind::TimedOut => AttachmentFailureCategory::Timeout,
                std::io::ErrorKind::UnexpectedEof
                | std::io::ErrorKind::InvalidData
                | std::io::ErrorKind::InvalidInput => AttachmentFailureCategory::InvalidResponse,
                _ => AttachmentFailureCategory::Connect,
            };
        }
        source = err.source();
    }
    if error.is_decode() || error.is_body() {
        AttachmentFailureCategory::InvalidResponse
    } else {
        AttachmentFailureCategory::Other
    }
}

pub(crate) fn snapshot_download_observation(
    observation: Option<&DownloadObservationHandle>,
) -> AttachmentEndpointOutcome {
    observation
        .map(|obs| {
            obs.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        })
        .unwrap_or_default()
}

/// Normalizes a Blossom server base URL or blob fetch URL to its canonical
/// origin (`scheme://host[:port]`), stripping userinfo, all path segments
/// (including non-terminal blob hashes like `/blobs/<hash>/download` and
/// sharded CDN prefixes like `/uploads2/a/b/<hash>`), queries, and fragments
/// so upload and download outcomes against the same Blossom server hash to the
/// identical `endpoint_ref` without leaking blob digests, shards, or tokens.
pub(crate) fn normalized_blossom_endpoint_url(url_or_server: &str) -> Option<String> {
    let parsed = Url::parse(url_or_server.trim()).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return None;
    }
    match parsed.origin() {
        url::Origin::Tuple(..) => Some(parsed.origin().ascii_serialization()),
        url::Origin::Opaque(_) => None,
    }
}

pub(crate) fn classify_http_status_failure(status: u16) -> AttachmentFailureCategory {
    match status {
        408 => AttachmentFailureCategory::Timeout,
        425 | 429 => AttachmentFailureCategory::RateLimited,
        400..=499 => AttachmentFailureCategory::ClientRejected,
        500..=599 => AttachmentFailureCategory::ServerError,
        300..=399 => AttachmentFailureCategory::Redirect,
        _ => AttachmentFailureCategory::Other,
    }
}

pub(crate) fn classify_upload_error(
    error: &AppError,
) -> (AttachmentUploadStage, AttachmentFailureCategory) {
    match error {
        AppError::MediaUploadTimedOut => (
            AttachmentUploadStage::Http,
            AttachmentFailureCategory::Timeout,
        ),
        AppError::MediaReferenceStaleEpoch { .. } => (
            AttachmentUploadStage::Verify,
            AttachmentFailureCategory::StaleEpoch,
        ),
        AppError::UnsafeMediaFetch(_) | AppError::MediaUnfetchable(_) => (
            AttachmentUploadStage::Auth,
            AttachmentFailureCategory::PolicyBlocked,
        ),
        AppError::MediaAttachmentRejected(_) => (
            AttachmentUploadStage::Encrypt,
            AttachmentFailureCategory::Validation,
        ),
        AppError::InvalidEncryptedMedia(msg) => {
            let lower = msg.to_ascii_lowercase();
            if lower.contains("cancelled") {
                (
                    AttachmentUploadStage::Http,
                    AttachmentFailureCategory::Cancelled,
                )
            } else if lower.contains("staging i/o")
                || lower.contains("media source unavailable")
                || lower.contains("staged media unavailable")
            {
                (
                    AttachmentUploadStage::Encrypt,
                    AttachmentFailureCategory::LocalIo,
                )
            } else if lower.contains("media staging failed")
                || lower.contains("reservation unavailable")
                || lower.contains("staged uploads")
            {
                (
                    AttachmentUploadStage::Encrypt,
                    AttachmentFailureCategory::Staging,
                )
            } else if lower.contains("endpoint") || lower.contains("locator") {
                (
                    AttachmentUploadStage::Auth,
                    AttachmentFailureCategory::PolicyBlocked,
                )
            } else if lower.contains("encryption") || lower.contains("key") {
                (
                    AttachmentUploadStage::Encrypt,
                    AttachmentFailureCategory::Crypto,
                )
            } else {
                (
                    AttachmentUploadStage::Encrypt,
                    AttachmentFailureCategory::Validation,
                )
            }
        }
        AppError::InvalidAppMessagePayload(_) => (
            AttachmentUploadStage::Encrypt,
            AttachmentFailureCategory::Validation,
        ),
        AppError::ExternalSignerUnavailable(_)
        | AppError::ExternalSignerUnanswered(_)
        | AppError::ExternalSignerMismatch
        | AppError::ExternalSignerRejected => (
            AttachmentUploadStage::Auth,
            AttachmentFailureCategory::AuthSigning,
        ),
        AppError::Storage(StorageError::Capacity(_)) => (
            AttachmentUploadStage::Encrypt,
            AttachmentFailureCategory::StorageFull,
        ),
        AppError::TransportClosed => (
            AttachmentUploadStage::Http,
            AttachmentFailureCategory::Cancelled,
        ),
        AppError::Io(_) => (
            AttachmentUploadStage::Encrypt,
            AttachmentFailureCategory::LocalIo,
        ),
        AppError::BlockingTask(_) | AppError::Storage(_) => (
            AttachmentUploadStage::Encrypt,
            AttachmentFailureCategory::Staging,
        ),
        AppError::BlobStore(msg) => {
            let lower = msg.to_ascii_lowercase();
            if lower.contains("timeout") || lower.contains("timed out") {
                (
                    AttachmentUploadStage::Http,
                    AttachmentFailureCategory::Timeout,
                )
            } else if lower.contains("descriptor")
                || lower.contains("hash")
                || lower.contains("size")
            {
                (
                    AttachmentUploadStage::Verify,
                    AttachmentFailureCategory::InvalidResponse,
                )
            } else {
                (
                    AttachmentUploadStage::Http,
                    AttachmentFailureCategory::Other,
                )
            }
        }
        _ => (
            AttachmentUploadStage::Encrypt,
            AttachmentFailureCategory::Other,
        ),
    }
}

fn parse_returned_http_status(lower: &str) -> Option<u16> {
    let after = lower.split_once("returned http ")?.1;
    let end = after
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(after.len());
    after[..end].parse::<u16>().ok()
}

pub(crate) fn classify_download_error(error: &AppError) -> AttachmentFailureCategory {
    match error {
        AppError::HeldForBlockedAccount
        | AppError::UnsafeMediaFetch(_)
        | AppError::MediaUnfetchable(_) => AttachmentFailureCategory::PolicyBlocked,
        AppError::MediaAttachmentRejected(_) => AttachmentFailureCategory::Validation,
        AppError::TransportClosed => AttachmentFailureCategory::Cancelled,
        AppError::Storage(StorageError::Capacity(_)) => AttachmentFailureCategory::StorageFull,
        AppError::InvalidEncryptedMedia(msg) => {
            if msg.contains("cancelled") {
                AttachmentFailureCategory::Cancelled
            } else if msg.to_ascii_lowercase().contains("staging i/o") {
                AttachmentFailureCategory::LocalIo
            } else if msg.contains("key") || msg.contains("secret") || msg.contains("epoch") {
                AttachmentFailureCategory::Crypto
            } else {
                AttachmentFailureCategory::Validation
            }
        }
        AppError::MediaDownloadFailed(msg) | AppError::BlobStore(msg) => {
            let lower = msg.to_ascii_lowercase();
            if lower.contains("cancelled") {
                AttachmentFailureCategory::Cancelled
            } else if lower.contains("permission revoked") {
                AttachmentFailureCategory::PolicyBlocked
            } else if lower.contains("timed out")
                || lower.contains("timeout")
                || lower.contains("stalled")
            {
                AttachmentFailureCategory::Timeout
            } else if let Some(status) = parse_returned_http_status(&lower) {
                classify_http_status_failure(status)
            } else if lower.contains("redirect") {
                AttachmentFailureCategory::Redirect
            } else if lower.contains("dns") || lower.contains("lookup") {
                AttachmentFailureCategory::Dns
            } else if lower.contains("connect") {
                AttachmentFailureCategory::Connect
            } else if lower.contains("hash does not match")
                || lower.contains("hash mismatch")
                || lower.contains("integrity")
                || lower.contains("decryption failed")
                || lower.contains("authentication failed")
            {
                AttachmentFailureCategory::IntegrityMismatch
            } else if lower.contains("free disk space unavailable")
                || lower.contains("capacity task failed")
                || lower.contains("checkpoint read failed")
                || lower.contains("checkpoint write failed")
                || lower.contains("checkpoint cleanup failed")
                || lower.contains("checkpoint unavailable")
                || lower.contains("checkpoint file unavailable")
                || lower.contains("checkpoint buffer unavailable")
                || lower.contains("attachment body buffer unavailable")
                || lower.contains("checkpoint metadata unavailable")
                || lower.contains("staging i/o")
            {
                AttachmentFailureCategory::LocalIo
            } else if lower.contains("insufficient disk space") {
                AttachmentFailureCategory::StorageFull
            } else if lower.contains("retained attachment copy")
                || lower.contains("checkpoint")
                || lower.contains("staging failed")
            {
                AttachmentFailureCategory::Staging
            } else if lower.contains("partial")
                || lower.contains("encoded")
                || lower.contains("truncated")
                || lower.contains("incomplete media body")
                || lower.contains("invalid response")
                || lower.contains("invalid descriptor")
            {
                AttachmentFailureCategory::InvalidResponse
            } else if lower.contains("exceeds") || lower.contains("size") {
                AttachmentFailureCategory::PolicyBlocked
            } else {
                AttachmentFailureCategory::Other
            }
        }
        AppError::Io(err) => {
            if err.kind() == std::io::ErrorKind::StorageFull {
                AttachmentFailureCategory::StorageFull
            } else {
                AttachmentFailureCategory::LocalIo
            }
        }
        AppError::BlockingTask(_) | AppError::Storage(_) => AttachmentFailureCategory::Staging,
        _ => AttachmentFailureCategory::Other,
    }
}

pub(crate) fn classify_download_failure(
    failure: &AttachmentDownloadFailure,
    observed_category: Option<AttachmentFailureCategory>,
) -> AttachmentFailureCategory {
    match failure {
        AttachmentDownloadFailure::SizeLimit(..) => AttachmentFailureCategory::PolicyBlocked,
        AttachmentDownloadFailure::UntrustedHost { .. } => {
            observed_category.unwrap_or(AttachmentFailureCategory::PolicyBlocked)
        }
        AttachmentDownloadFailure::StorageBlocked { .. } => AttachmentFailureCategory::StorageFull,
        AttachmentDownloadFailure::FileRequired => AttachmentFailureCategory::Staging,
        AttachmentDownloadFailure::Retry(err)
        | AttachmentDownloadFailure::Stop(err)
        | AttachmentDownloadFailure::MissingBlob(err) => {
            let err_category = classify_download_error(err);
            if err_category == AttachmentFailureCategory::Cancelled {
                AttachmentFailureCategory::Cancelled
            } else {
                observed_category.unwrap_or(err_category)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalized_blossom_endpoint_url_normalizes_to_origin_without_hashes_or_shards() {
        let hash = "ab".repeat(32);
        let other_hash = "cd".repeat(32);
        for (input, expected) in [
            ("https://blossom.primal.net", "https://blossom.primal.net"),
            ("https://blossom.primal.net/", "https://blossom.primal.net"),
            (
                "https://blossom.primal.net/upload",
                "https://blossom.primal.net",
            ),
            (
                &format!("https://blossom.primal.net/{hash}"),
                "https://blossom.primal.net",
            ),
            (
                &format!("https://blossom.primal.net/{hash}.bin"),
                "https://blossom.primal.net",
            ),
            (
                &format!("https://blossom.primal.net/blobs/{hash}/download"),
                "https://blossom.primal.net",
            ),
            (
                &format!(
                    "https://user:secret@BLOSSOM.PRIMAL.NET:443/prefix/{other_hash}?token=xyz#frag"
                ),
                "https://blossom.primal.net",
            ),
            (
                &format!("https://r2a.primal.net/uploads2/a/b/{hash}"),
                "https://r2a.primal.net",
            ),
            (
                &format!("http://127.0.0.1:8080/blobs/{hash}/download"),
                "http://127.0.0.1:8080",
            ),
        ] {
            assert_eq!(
                normalized_blossom_endpoint_url(input).as_deref(),
                Some(expected),
                "input: {input}"
            );
        }

        // Upload, direct blob fetch, and non-terminal hash fetch against the
        // same Blossom server all hash to the identical `EndpointRef`.
        let upload_ref = marmot_forensics::v5::EndpointRef::from_normalized_url(
            &normalized_blossom_endpoint_url("https://blossom.primal.net/upload").unwrap(),
        )
        .unwrap();
        let blob_ref = marmot_forensics::v5::EndpointRef::from_normalized_url(
            &normalized_blossom_endpoint_url(&format!("https://blossom.primal.net/{hash}"))
                .unwrap(),
        )
        .unwrap();
        let non_terminal_ref = marmot_forensics::v5::EndpointRef::from_normalized_url(
            &normalized_blossom_endpoint_url(&format!(
                "https://blossom.primal.net/blobs/{hash}/download"
            ))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(upload_ref, blob_ref);
        assert_eq!(upload_ref, non_terminal_ref);

        // Two different sharded CDN paths on the same origin produce identical
        // normalized origins (zero digest bits leak into `endpoint_ref`).
        assert_eq!(
            normalized_blossom_endpoint_url(&format!("https://r2a.primal.net/uploads2/a/b/{hash}")),
            normalized_blossom_endpoint_url(&format!(
                "https://r2a.primal.net/uploads2/c/d/{other_hash}"
            )),
        );

        assert_eq!(normalized_blossom_endpoint_url("wss://relay.example"), None);
        assert_eq!(normalized_blossom_endpoint_url("not a url"), None);
    }

    #[test]
    fn download_observation_clears_stale_status_and_preserves_selected_endpoint() {
        let obs = Arc::new(StdMutex::new(AttachmentEndpointOutcome::default()));
        record_download_endpoint(Some(&obs), "https://first.example/blob");
        record_download_http_status(Some(&obs), 503);
        record_download_failure_category(Some(&obs), AttachmentFailureCategory::ServerError);

        // In-place retry / redirect clears stale status & failure category while
        // keeping the selected Blossom server origin intact.
        clear_download_attempt_outcome(Some(&obs));
        let reset = snapshot_download_observation(Some(&obs));
        assert_eq!(reset.endpoint_url.as_deref(), Some("https://first.example"));
        assert_eq!(reset.http_status, None);
        assert_eq!(reset.failure_category, None);

        // Switching to a non-HTTP candidate clears stale endpoint, status, and failure.
        record_download_http_status(Some(&obs), 503);
        record_download_endpoint(Some(&obs), "wss://not-http.example/blob");
        let cleared = snapshot_download_observation(Some(&obs));
        assert_eq!(cleared.endpoint_url, None);
        assert_eq!(cleared.http_status, None);
        assert_eq!(cleared.failure_category, None);

        // A new HTTP 200 clears any prior failure category without overwriting the
        // selected server endpoint.
        record_download_endpoint(Some(&obs), "https://second.example/upload");
        record_download_failure_category(Some(&obs), AttachmentFailureCategory::Timeout);
        record_download_http_status(Some(&obs), 200);
        let ok = snapshot_download_observation(Some(&obs));
        assert_eq!(ok.endpoint_url.as_deref(), Some("https://second.example"));
        assert_eq!(ok.http_status, Some(200));
        assert_eq!(ok.failure_category, None);
        assert_eq!(ok.effective_failure_category(), None);

        // Non-2xx status without an explicit category falls back via classify_http_status_failure.
        record_download_http_status(Some(&obs), 503);
        let err = snapshot_download_observation(Some(&obs));
        assert_eq!(
            err.effective_failure_category(),
            Some(AttachmentFailureCategory::ServerError)
        );
    }

    #[test]
    fn error_classifiers_handle_capacity_cancellation_staging_truncation_and_http_status() {
        assert_eq!(
            classify_upload_error(&AppError::Storage(StorageError::Capacity("full".into()))),
            (
                AttachmentUploadStage::Encrypt,
                AttachmentFailureCategory::StorageFull,
            )
        );
        assert_eq!(
            classify_upload_error(&AppError::TransportClosed),
            (
                AttachmentUploadStage::Http,
                AttachmentFailureCategory::Cancelled,
            )
        );
        assert_eq!(
            classify_download_error(&AppError::Storage(StorageError::Capacity("full".into()))),
            AttachmentFailureCategory::StorageFull
        );
        assert_eq!(
            classify_download_error(&AppError::TransportClosed),
            AttachmentFailureCategory::Cancelled
        );
        assert_eq!(
            classify_download_error(&AppError::BlobStore("file download staging failed".into())),
            AttachmentFailureCategory::Staging
        );
        assert_eq!(
            classify_download_error(&AppError::BlobStore("file response truncated".into())),
            AttachmentFailureCategory::InvalidResponse
        );
        assert_eq!(
            classify_download_error(&AppError::MediaDownloadFailed(
                "incomplete media body".into()
            )),
            AttachmentFailureCategory::InvalidResponse
        );
        assert_eq!(
            classify_download_error(&AppError::Io(std::io::Error::from(
                std::io::ErrorKind::StorageFull
            ))),
            AttachmentFailureCategory::StorageFull
        );
        assert_eq!(
            classify_download_error(&AppError::Io(std::io::Error::other("disk write failed"))),
            AttachmentFailureCategory::LocalIo
        );
        let obs = Arc::new(std::sync::Mutex::new(AttachmentEndpointOutcome::default()));
        record_download_failure_category(Some(&obs), AttachmentFailureCategory::Timeout);
        record_download_failure_category_if_unset(Some(&obs), AttachmentFailureCategory::Other);
        assert_eq!(
            snapshot_download_observation(Some(&obs)).failure_category,
            Some(AttachmentFailureCategory::Timeout)
        );
        assert_eq!(
            classify_download_error(&AppError::BlobStore("download returned HTTP 503".into())),
            AttachmentFailureCategory::ServerError
        );
        assert_eq!(
            classify_download_error(&AppError::BlobStore(
                "automatic attachment permission revoked".into()
            )),
            AttachmentFailureCategory::PolicyBlocked
        );
        assert_eq!(
            classify_download_error(&AppError::BlobStore("free disk space unavailable".into())),
            AttachmentFailureCategory::LocalIo
        );
        assert_eq!(
            classify_download_error(&AppError::BlobStore("file checkpoint unavailable".into())),
            AttachmentFailureCategory::LocalIo
        );
        assert_eq!(
            classify_download_error(&AppError::InvalidEncryptedMedia(
                "media staging I/O failed".into()
            )),
            AttachmentFailureCategory::LocalIo
        );
        assert_eq!(
            classify_download_error(&AppError::BlobStore(
                "insufficient disk space for attachment publication".into()
            )),
            AttachmentFailureCategory::StorageFull
        );
    }

    #[test]
    fn checkpoint_io_errors_classify_as_local_io_while_partial_http_stays_invalid_response() {
        // Exact error strings emitted by `attachment_resume.rs` across both the
        // in-memory and file download paths must classify as `LocalIo` even
        // though they contain the word "partial".
        for msg in [
            "partial checkpoint read failed",
            "partial file checkpoint unavailable",
            "file checkpoint unavailable",
            "partial checkpoint write failed",
            "partial checkpoint cleanup failed",
            "partial checkpoint metadata unavailable",
            "attachment checkpoint file unavailable",
            "attachment checkpoint buffer unavailable",
        ] {
            let err = AppError::BlobStore(msg.into());
            assert_eq!(
                classify_download_error(&err),
                AttachmentFailureCategory::LocalIo,
                "expected LocalIo for {msg:?}"
            );
            assert_eq!(
                classify_download_failure(&AttachmentDownloadFailure::Retry(err), None),
                AttachmentFailureCategory::LocalIo,
                "expected LocalIo via Retry wrapper for {msg:?}"
            );
        }

        // Non-I/O checkpoint/staging failures classify as `Staging`, not `InvalidResponse`.
        for msg in [
            "partial checkpoint task failed",
            "partial file checkpoint task failed",
            "file checkpoint incomplete",
            "partial checkpoint no longer admitted",
        ] {
            assert_eq!(
                classify_download_error(&AppError::BlobStore(msg.into())),
                AttachmentFailureCategory::Staging,
                "expected Staging for {msg:?}"
            );
        }

        // Partial/truncated HTTP protocol responses still classify as `InvalidResponse`.
        for msg in [
            "unexpected file partial response",
            "invalid file partial response",
            "invalid partial response",
            "file response truncated",
        ] {
            assert_eq!(
                classify_download_error(&AppError::BlobStore(msg.into())),
                AttachmentFailureCategory::InvalidResponse,
                "expected InvalidResponse for {msg:?}"
            );
        }
    }

    #[test]
    fn select_aggregate_observation_is_locator_order_independent() {
        let retry_503 = CandidateDownloadObservation {
            kind: CandidateFailureKind::Retryable,
            outcome: AttachmentEndpointOutcome {
                endpoint_url: Some("https://retry.example".into()),
                http_status: Some(503),
                failure_category: Some(AttachmentFailureCategory::ServerError),
            },
        };
        let missing_404 = CandidateDownloadObservation {
            kind: CandidateFailureKind::NotFound,
            outcome: AttachmentEndpointOutcome {
                endpoint_url: Some("https://missing.example".into()),
                http_status: Some(404),
                failure_category: Some(AttachmentFailureCategory::ClientRejected),
            },
        };
        let truncated_200 = CandidateDownloadObservation {
            kind: CandidateFailureKind::Retryable,
            outcome: AttachmentEndpointOutcome {
                endpoint_url: Some("https://trunc.example".into()),
                http_status: Some(200),
                failure_category: Some(AttachmentFailureCategory::InvalidResponse),
            },
        };

        // Single deciding retryable server keeps endpoint, status, and category in both orders.
        let forward = select_aggregate_observation(
            &[retry_503.clone(), missing_404.clone()],
            |k| k == CandidateFailureKind::Retryable,
            AttachmentFailureCategory::Other,
        );
        let reverse = select_aggregate_observation(
            &[missing_404, retry_503.clone()],
            |k| k == CandidateFailureKind::Retryable,
            AttachmentFailureCategory::Other,
        );
        assert_eq!(
            forward.endpoint_url.as_deref(),
            Some("https://retry.example")
        );
        assert_eq!(forward.http_status, Some(503));
        assert_eq!(
            forward.failure_category,
            Some(AttachmentFailureCategory::ServerError)
        );
        assert_eq!(forward.endpoint_url, reverse.endpoint_url);
        assert_eq!(forward.http_status, reverse.http_status);
        assert_eq!(forward.failure_category, reverse.failure_category);

        // Heterogeneous retryable aggregate omits ambiguous endpoint/status in both orders.
        let mixed_fwd = select_aggregate_observation(
            &[retry_503.clone(), truncated_200.clone()],
            |k| k == CandidateFailureKind::Retryable,
            AttachmentFailureCategory::Other,
        );
        let mixed_rev = select_aggregate_observation(
            &[truncated_200, retry_503],
            |k| k == CandidateFailureKind::Retryable,
            AttachmentFailureCategory::Other,
        );
        assert_eq!(mixed_fwd.endpoint_url, None);
        assert_eq!(mixed_fwd.http_status, None);
        assert_eq!(
            mixed_fwd.failure_category,
            Some(AttachmentFailureCategory::Other)
        );
        assert_eq!(mixed_fwd.endpoint_url, mixed_rev.endpoint_url);
        assert_eq!(mixed_fwd.http_status, mixed_rev.http_status);
        assert_eq!(mixed_fwd.failure_category, mixed_rev.failure_category);
    }

    #[test]
    fn media_audit_sink_preserves_consent_boundary_and_reconnect_handoff() {
        let dir = tempfile::tempdir().unwrap();
        let open_v5 = |name: &str| {
            let path = dir.path().join(name);
            let rec = marmot_forensics::JsonlRecorder::open_v5_with_account_ref(
                &path,
                "0123456789abcdef0123456789abcdef".into(),
                None,
                marmot_forensics::v5::Producer {
                    mdk_revision: None,
                    build_profile: marmot_forensics::v5::BuildProfile::Debug,
                    platform: marmot_forensics::v5::Platform::Other,
                    host_build: None,
                },
            )
            .unwrap();
            (path, SharedRecorder::new(Box::new(rec)))
        };
        let attachment_rows = |path: &std::path::Path| -> Vec<serde_json::Value> {
            std::fs::read_to_string(path)
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
                .filter(|v| {
                    matches!(
                        v["event"]["type"].as_str(),
                        Some("attachment_upload_outcome" | "attachment_download_outcome")
                    )
                })
                .collect()
        };

        // 1. Disabled in place: writes drop immediately and are NEVER replayed
        //    if the user later enables audit logging.
        let (path_opt_in, shared_disabled) = open_v5("opt-in-boundary.jsonl");
        shared_disabled.swap(Box::new(marmot_forensics::NoopRecorder));
        let sink = MediaAuditSink::standalone(shared_disabled.clone());
        assert!(!sink.is_accepting_v5());
        sink.record(AuditRecord::new(
            Some("aa".repeat(16)),
            AuditEventKind::AttachmentDownloadOutcome {
                endpoint_url: None,
                outcome: AttachmentDownloadStatus::Completed,
                failure_category: None,
                http_status_class: None,
                retry_count: 0,
                duration_ms: 1,
            },
        ));
        let (_, enabled_rec) = open_v5("opt-in-boundary.jsonl");
        // Re-enable on the live handle and verify zero retroactive rows.
        sink.finish_reconnect(enabled_rec);
        assert!(attachment_rows(&path_opt_in).is_empty());

        // 2. Uninterrupted consent across reconnect: rows buffered during
        //    reconnect flush once in order to the replacement recorder.
        let (path_reconnect, rec1) = open_v5("reconnect-preserve.jsonl");
        let sink = MediaAuditSink::standalone(rec1.clone());
        let upload_audit =
            AttachmentAuditRecorder::new(sink.clone(), "bb".repeat(16)).expect("active");
        sink.begin_reconnect(|| {
            let was_v5 = rec1.records_v5();
            rec1.swap(Box::new(marmot_forensics::NoopRecorder));
            was_v5
        });
        assert!(sink.is_accepting_v5());
        upload_audit.record_upload(UploadAuditOutcome {
            endpoint_url: Some("https://blossom.reconnect.test/upload"),
            stage: AttachmentUploadStage::Verify,
            outcome: AttachmentUploadStatus::Succeeded,
            failure_category: None,
            http_status: Some(200),
            payload_bytes: Some(2048),
            duration_ms: 12,
        });
        assert!(attachment_rows(&path_reconnect).is_empty());
        let (_, rec2) = open_v5("reconnect-preserve.jsonl");
        sink.finish_reconnect(rec2);
        let rows = attachment_rows(&path_reconnect);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["event"]["type"], "attachment_upload_outcome");
        assert_eq!(rows[0]["event"]["outcome"], "succeeded");

        // 3. Opt-out during reconnect discards buffered rows cleanly.
        let (path_opt_out, rec3) = open_v5("reconnect-opt-out.jsonl");
        let sink = MediaAuditSink::standalone(rec3.clone());
        let upload_audit =
            AttachmentAuditRecorder::new(sink.clone(), "cc".repeat(16)).expect("active");
        sink.begin_reconnect(|| {
            let was_v5 = rec3.records_v5();
            rec3.swap(Box::new(marmot_forensics::NoopRecorder));
            was_v5
        });
        upload_audit.record_upload(UploadAuditOutcome {
            endpoint_url: Some("https://blossom.optout.test/upload"),
            stage: AttachmentUploadStage::Verify,
            outcome: AttachmentUploadStatus::Succeeded,
            failure_category: None,
            http_status: Some(200),
            payload_bytes: Some(2048),
            duration_ms: 5,
        });
        sink.finish_reconnect(SharedRecorder::disabled());
        assert!(!sink.is_accepting_v5());
        assert!(attachment_rows(&path_opt_out).is_empty());
        assert!(sink.take_pending_on_shutdown().is_none());

        // 4. Shutdown during reconnect hands pending rows to teardown once.
        let (_, rec4) = open_v5("reconnect-shutdown.jsonl");
        let sink = MediaAuditSink::standalone(rec4.clone());
        sink.begin_reconnect(|| {
            let was_v5 = rec4.records_v5();
            rec4.swap(Box::new(marmot_forensics::NoopRecorder));
            was_v5
        });
        sink.record(AuditRecord::new(
            Some("dd".repeat(16)),
            AuditEventKind::AttachmentDownloadOutcome {
                endpoint_url: None,
                outcome: AttachmentDownloadStatus::Completed,
                failure_category: None,
                http_status_class: None,
                retry_count: 0,
                duration_ms: 3,
            },
        ));
        let drained = sink.take_pending_on_shutdown().expect("pending rows");
        assert_eq!(drained.records.len(), 1);
        assert!(!sink.is_accepting_v5());
        assert!(sink.take_pending_on_shutdown().is_none());

        // 5. Off-then-on toggle during reconnect discards both rows buffered
        //    before opt-out and rows arriving after opt-out on reopen AND
        //    shutdown.
        for is_shutdown in [false, true] {
            let consent = Arc::new(crate::audit_log::AuditConsentTracker::enabled_standalone());
            let (path_toggle, rec_before) = open_v5(if is_shutdown {
                "reconnect-toggle-shutdown.jsonl"
            } else {
                "reconnect-toggle-reopen.jsonl"
            });
            let sink = MediaAuditSink::live(rec_before.clone(), consent.clone());
            sink.begin_reconnect(|| {
                let was_v5 = rec_before.records_v5();
                rec_before.swap(Box::new(marmot_forensics::NoopRecorder));
                was_v5
            });
            // Row buffered before opt-out.
            sink.record(AuditRecord::new(
                Some("ee".repeat(16)),
                AuditEventKind::AttachmentDownloadOutcome {
                    endpoint_url: None,
                    outcome: AttachmentDownloadStatus::Completed,
                    failure_category: None,
                    http_status_class: None,
                    retry_count: 0,
                    duration_ms: 2,
                },
            ));
            // Opt out during reconnect, then commit another row, then re-enable.
            {
                let _lock = consent.lock_write();
                let w = consent.begin_write(false);
                w.commit(false);
            }
            assert!(!sink.is_accepting_v5());
            sink.record(AuditRecord::new(
                Some("ff".repeat(16)),
                AuditEventKind::AttachmentDownloadOutcome {
                    endpoint_url: None,
                    outcome: AttachmentDownloadStatus::Completed,
                    failure_category: None,
                    http_status_class: None,
                    retry_count: 0,
                    duration_ms: 4,
                },
            ));
            {
                let _lock = consent.lock_write();
                let w = consent.begin_write(true);
                w.commit(true);
            }
            assert!(!sink.is_accepting_v5());
            if is_shutdown {
                assert!(sink.take_pending_on_shutdown().is_none());
            } else {
                let (_, rec_after) = open_v5("reconnect-toggle-reopen.jsonl");
                sink.finish_reconnect(rec_after);
                assert!(
                    attachment_rows(&path_toggle).is_empty(),
                    "off-then-on toggle during reconnect must flush zero rows on reopen"
                );
                assert!(sink.is_accepting_v5());
            }
        }

        // 6. Active sink immediately fences writes when persisted consent opts
        //    out, even before `sync_active` swaps the recorder, and resumes
        //    cleanly after a subsequent `sync_active`.
        {
            let consent = Arc::new(crate::audit_log::AuditConsentTracker::enabled_standalone());
            let (path_active_fence, rec_active) = open_v5("active-opt-out-fence.jsonl");
            let sink = MediaAuditSink::live(rec_active.clone(), consent.clone());
            assert!(sink.is_accepting_v5());
            {
                let _lock = consent.lock_write();
                let w = consent.begin_write(false);
                w.commit(false);
            }
            assert!(
                !sink.is_accepting_v5(),
                "active sink must fence immediately once persisted opt-out bumps generation"
            );
            sink.record(AuditRecord::new(
                Some("11".repeat(16)),
                AuditEventKind::AttachmentDownloadOutcome {
                    endpoint_url: None,
                    outcome: AttachmentDownloadStatus::Completed,
                    failure_category: None,
                    http_status_class: None,
                    retry_count: 0,
                    duration_ms: 1,
                },
            ));
            assert!(
                attachment_rows(&path_active_fence).is_empty(),
                "active sink must drop rows after opt-out even before worker ApplyAuditLogSetting runs"
            );
            {
                let _lock = consent.lock_write();
                let w = consent.begin_write(true);
                w.commit(true);
            }
            sink.sync_active(rec_active);
            assert!(sink.is_accepting_v5());
        }

        // 7. Reconnect buffer enforces `MAX_RECONNECT_BUFFERED_AUDIT_ROWS`
        //    (1024) under churn past the cap and releases on transition.
        {
            let (_, rec_cap) = open_v5("reconnect-cap.jsonl");
            let sink = MediaAuditSink::standalone(rec_cap.clone());
            sink.begin_reconnect(|| {
                let was_v5 = rec_cap.records_v5();
                rec_cap.swap(Box::new(marmot_forensics::NoopRecorder));
                was_v5
            });
            for i in 0..(MAX_RECONNECT_BUFFERED_AUDIT_ROWS + 25) {
                sink.record(AuditRecord::new(
                    Some("22".repeat(16)),
                    AuditEventKind::AttachmentDownloadOutcome {
                        endpoint_url: None,
                        outcome: AttachmentDownloadStatus::Completed,
                        failure_category: None,
                        http_status_class: None,
                        retry_count: 0,
                        duration_ms: i as u64,
                    },
                ));
            }
            let drained = sink
                .take_pending_on_shutdown()
                .expect("capped pending rows");
            assert_eq!(
                drained.records.len(),
                MAX_RECONNECT_BUFFERED_AUDIT_ROWS,
                "reconnect buffer must retain at most MAX_RECONNECT_BUFFERED_AUDIT_ROWS rows"
            );
            assert!(sink.take_pending_on_shutdown().is_none());
        }

        // 8. Installing a still-enabled v5 recorder via `live`, `sync_active`,
        //    or `finish_reconnect` AFTER `consent` transitioned to disabled
        //    must reject v5 acceptance and emit zero rows.
        {
            let (path_opted_out, rec_opted_out) = open_v5("active-after-opt-out.jsonl");
            let consent = Arc::new(crate::audit_log::AuditConsentTracker::new());
            {
                let _lock = consent.lock_write();
                consent.begin_write(true).commit(true);
            }
            {
                let _lock = consent.lock_write();
                consent.begin_write(false).commit(false);
            }
            let sample = || {
                AuditRecord::new(
                    Some("33".repeat(16)),
                    AuditEventKind::AttachmentDownloadOutcome {
                        endpoint_url: None,
                        outcome: AttachmentDownloadStatus::Completed,
                        failure_category: None,
                        http_status_class: None,
                        retry_count: 0,
                        duration_ms: 1,
                    },
                )
            };

            let sink_live = MediaAuditSink::live(rec_opted_out.clone(), consent.clone());
            assert!(!sink_live.is_accepting_v5());
            sink_live.record(sample());

            sink_live.sync_active(rec_opted_out.clone());
            assert!(!sink_live.is_accepting_v5());
            sink_live.record(sample());

            sink_live.finish_reconnect(rec_opted_out.clone());
            assert!(!sink_live.is_accepting_v5());
            sink_live.record(sample());

            rec_opted_out.finish(marmot_forensics::v5::RecordingStopReason::CleanRuntimeShutdown);
            assert_eq!(
                attachment_rows(&path_opted_out).len(),
                0,
                "live/sync_active/finish_reconnect after opt-out must emit zero rows"
            );
        }
    }

    #[test]
    fn classify_upload_error_distinguishes_local_io_and_staging_from_validation() {
        assert_eq!(
            classify_upload_error(&crate::media::outgoing::staging_error(
                media_store::MediaError::Io(std::io::ErrorKind::PermissionDenied),
            )),
            (
                AttachmentUploadStage::Encrypt,
                AttachmentFailureCategory::LocalIo,
            )
        );
        assert_eq!(
            classify_upload_error(&AppError::InvalidEncryptedMedia(
                "media source unavailable".into(),
            )),
            (
                AttachmentUploadStage::Encrypt,
                AttachmentFailureCategory::LocalIo,
            )
        );
        assert_eq!(
            classify_upload_error(&AppError::InvalidEncryptedMedia(
                "staged media unavailable".into(),
            )),
            (
                AttachmentUploadStage::Encrypt,
                AttachmentFailureCategory::LocalIo,
            )
        );
        assert_eq!(
            classify_upload_error(&AppError::InvalidEncryptedMedia(
                "media staging failed".into(),
            )),
            (
                AttachmentUploadStage::Encrypt,
                AttachmentFailureCategory::Staging,
            )
        );
        assert_eq!(
            classify_upload_error(&AppError::InvalidEncryptedMedia(
                "outgoing attachment reservation unavailable".into(),
            )),
            (
                AttachmentUploadStage::Encrypt,
                AttachmentFailureCategory::Staging,
            )
        );
    }
}

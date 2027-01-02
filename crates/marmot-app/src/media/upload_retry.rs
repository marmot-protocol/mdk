//! Bounded extra passes over the servers of one attachment upload.
//!
//! One refused connection, `429` or `5xx` used to end the whole send although
//! the same body is accepted a moment later. An upload names its body by hash,
//! so repeating it is safe: a server that already stored the blob answers with
//! the same descriptor.

use std::time::Duration;

use super::audit::{classify_http_status_failure, classify_upload_error};
use super::upload_error_summary;
use crate::AppError;
use marmot_forensics::{AttachmentFailureCategory, AttachmentUploadStage};

/// Pause before each extra pass. Together they outlast a short signal loss.
const UPLOAD_RETRY_DELAYS: [Duration; 3] = [
    Duration::from_secs(1),
    Duration::from_secs(3),
    Duration::from_secs(8),
];
/// How long extra passes may start, counted from the end of the first pass: a
/// slow upload, or one that waited for a silent server first, is repeated too.
/// A pass that started gets the whole transfer deadline again.
const UPLOAD_RETRY_WINDOW: Duration = Duration::from_secs(60);

/// Why one server did not take the body.
#[derive(Debug)]
pub(crate) struct UploadFailure {
    pub(super) error: AppError,
    /// The same request may succeed shortly: the connection failed, or the
    /// server answered that it is busy or broken. A refusal, a rejected host
    /// and an answer that does not describe the body are final. So is a time
    /// limit, so that a stalled server does not multiply the wait.
    pub(super) transient: bool,
    pub(super) stage: AttachmentUploadStage,
    pub(super) status: Option<u16>,
    pub(super) category: AttachmentFailureCategory,
}

impl UploadFailure {
    /// A connection that failed or broke, unless it ran into a time limit.
    #[cfg(test)]
    pub(super) fn connection(error: AppError) -> Self {
        let (_, category) = classify_upload_error(&error);
        Self {
            transient: !matches!(error, AppError::MediaUploadTimedOut),
            stage: AttachmentUploadStage::Http,
            status: None,
            category,
            error,
        }
    }

    pub(super) fn auth(
        error: AppError,
        transient: bool,
        category: AttachmentFailureCategory,
    ) -> Self {
        Self {
            transient,
            stage: AttachmentUploadStage::Auth,
            status: None,
            category,
            error,
        }
    }

    pub(super) fn http(
        error: AppError,
        transient: bool,
        status: Option<u16>,
        category: AttachmentFailureCategory,
    ) -> Self {
        Self {
            transient,
            stage: AttachmentUploadStage::Http,
            status,
            category,
            error,
        }
    }

    pub(super) fn verify(
        error: AppError,
        status: Option<u16>,
        category: AttachmentFailureCategory,
    ) -> Self {
        Self {
            transient: false,
            stage: AttachmentUploadStage::Verify,
            status,
            category,
            error,
        }
    }

    pub(super) fn from_status(status: reqwest::StatusCode, error: AppError) -> Self {
        let code = status.as_u16();
        Self {
            error,
            transient: status.is_server_error()
                || matches!(
                    status,
                    reqwest::StatusCode::REQUEST_TIMEOUT
                        | reqwest::StatusCode::TOO_EARLY
                        | reqwest::StatusCode::TOO_MANY_REQUESTS
                ),
            stage: AttachmentUploadStage::Http,
            status: Some(code),
            category: classify_http_status_failure(code),
        }
    }
}

impl From<AppError> for UploadFailure {
    fn from(error: AppError) -> Self {
        let (stage, category) = classify_upload_error(&error);
        Self {
            error,
            transient: false,
            stage,
            status: None,
            category,
        }
    }
}

impl From<UploadFailure> for AppError {
    fn from(failure: UploadFailure) -> Self {
        failure.error
    }
}

/// The passes of one upload over its ordered servers.
pub(super) struct UploadPasses {
    window_start: Option<tokio::time::Instant>,
    delays: std::slice::Iter<'static, Duration>,
    /// What each server answered, and whether it may be asked again.
    servers: Vec<Option<(String, bool)>>,
    timed_out: bool,
}

impl UploadPasses {
    pub(super) fn new(servers: usize) -> Self {
        Self {
            window_start: None,
            delays: UPLOAD_RETRY_DELAYS.iter(),
            servers: (0..servers).map(|_| None).collect(),
            timed_out: false,
        }
    }

    /// Whether this pass asks the server at `index`.
    pub(super) fn admits(&self, index: usize) -> bool {
        self.servers[index]
            .as_ref()
            .is_none_or(|(_, transient)| *transient)
    }

    pub(super) fn record(&mut self, index: usize, failure: &UploadFailure) {
        self.timed_out |= matches!(failure.error, AppError::MediaUploadTimedOut);
        let first = self.servers[index].take();
        // A repeat of a passing failure keeps the first text: a busy server's
        // own words say more than the refused connection after them.
        let summary = match first {
            Some((summary, _)) if failure.transient => summary,
            _ => upload_error_summary(&failure.error),
        };
        self.servers[index] = Some((summary, failure.transient));
    }

    /// Calls `pausing` and waits before the next pass. `false` at once when no
    /// server may be asked again or the passes are used up.
    pub(super) async fn next(&mut self, pausing: impl FnOnce()) -> bool {
        if !(0..self.servers.len()).any(|index| self.admits(index)) {
            return false;
        }
        let Some(delay) = self.delays.next() else {
            return false;
        };
        let window_start = self
            .window_start
            .get_or_insert_with(tokio::time::Instant::now);
        if window_start.elapsed() + *delay > UPLOAD_RETRY_WINDOW {
            return false;
        }
        pausing();
        tokio::time::sleep(*delay).await;
        true
    }

    /// The aggregate error of an upload no server took. Any pre-publication
    /// timeout keeps it safely retryable, even when another server returned a
    /// terminal rejection.
    pub(super) fn into_error(self) -> AppError {
        if self.timed_out {
            return AppError::MediaUploadTimedOut;
        }
        let failures = self
            .servers
            .iter()
            .enumerate()
            .filter_map(|(index, failure)| {
                let (summary, _) = failure.as_ref()?;
                Some(format!("server {}: {summary}", index + 1))
            })
            .collect::<Vec<_>>();
        AppError::BlobStore(format!(
            "upload failed for all Blossom servers: {}",
            failures.join("; ")
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(code: u16) -> UploadFailure {
        UploadFailure::from_status(
            reqwest::StatusCode::from_u16(code).unwrap(),
            AppError::BlobStore(format!("upload returned HTTP {code}")),
        )
    }

    #[test]
    fn only_a_busy_or_broken_server_is_asked_again() {
        for code in [408, 425, 429, 500, 502, 503, 504] {
            let mut passes = UploadPasses::new(1);
            passes.record(0, &status(code));
            assert!(passes.admits(0), "HTTP {code} may pass");
        }
        for code in [400, 401, 403, 404, 411, 413, 415] {
            let mut passes = UploadPasses::new(1);
            passes.record(0, &status(code));
            assert!(!passes.admits(0), "HTTP {code} is final");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_final_refusal_ends_the_upload_without_waiting() {
        let started = tokio::time::Instant::now();
        let mut passes = UploadPasses::new(2);
        passes.record(0, &status(413));
        passes.record(1, &status(401));
        assert!(!passes.next(|| unreachable!("no pause follows")).await);
        assert_eq!(started.elapsed(), Duration::ZERO);
        assert_eq!(
            passes.into_error().to_string(),
            AppError::BlobStore(
                "upload failed for all Blossom servers: server 1: upload returned HTTP 413; \
                 server 2: upload returned HTTP 401"
                    .into()
            )
            .to_string()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn the_extra_passes_are_bounded_in_number() {
        let started = tokio::time::Instant::now();
        let mut passes = UploadPasses::new(1);
        let mut extra = 0;
        loop {
            passes.record(0, &status(503));
            if !passes.next(|| {}).await {
                break;
            }
            extra += 1;
        }
        assert_eq!(extra, 3);
        assert_eq!(started.elapsed(), Duration::from_secs(12));
    }

    #[tokio::test(start_paused = true)]
    async fn an_upload_that_took_longer_than_the_window_is_sent_once_more() {
        let long_upload = UPLOAD_RETRY_WINDOW + Duration::from_secs(10);
        let mut passes = UploadPasses::new(1);
        tokio::time::sleep(long_upload).await;
        passes.record(0, &status(503));
        assert!(passes.next(|| {}).await);
        tokio::time::sleep(long_upload).await;
        passes.record(0, &status(503));
        assert!(!passes.next(|| unreachable!("no pause follows")).await);
    }

    #[tokio::test(start_paused = true)]
    async fn a_time_limit_is_not_spent_twice() {
        let mut passes = UploadPasses::new(1);
        passes.record(0, &UploadFailure::connection(AppError::MediaUploadTimedOut));
        assert!(!passes.next(|| unreachable!("no pause follows")).await);
        assert!(matches!(passes.into_error(), AppError::MediaUploadTimedOut));
    }
}

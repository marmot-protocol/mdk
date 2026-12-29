//! Multi-relay fan-out target resolution, opportunistic server `kind 10050`
//! inbox discovery, and bounded non-blocking retry for `kind 446` push
//! notification triggers (#4668).
//!
//! Managed account workers turn on detached mode
//! ([`AppClient::detach_push_triggers`]): the worker chooses the recipients
//! and tokens, then attempt 1 (with all currently known endpoints,
//! `[token relay_hints..., cached server 10050...]`), its retries and
//! opportunistic server `kind 10050` refreshes run beside the worker under
//! `runtime::account_worker::push_triggers`, so no push relay stalls a caller
//! or holds the serialized account worker lane.
//!
//! Every background task holds only T1/T2-compliant handles (`MarmotApp`,
//! `MarmotRelayPlaneAccountAdapter`, `MarmotRelayPlane`) and no borrow of
//! `AppClient`, engine, session, or account SQLite state. Retries stop
//! immediately on acceptance, freshness expiry, retry-budget exhaustion,
//! permanent failure (`AuthRequired`, `TooLarge`, `Blocked`, `Invalid`,
//! `AccountUnlinked`), or cancellation (shutdown, sign-out, unlink, client
//! replacement). Direct `AppClient` callers run every attempt inline without
//! spawning detached tasks.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cgka_traits::{
    GroupId, TransportAdapterError, TransportEndpoint, TransportEndpointFailure,
    TransportEndpointFailureKind, TransportEndpointRejectionCategory,
};
use futures::stream::{FuturesUnordered, StreamExt};
use tokio::sync::watch;
use tokio::time::Instant as TokioInstant;
use tokio_util::sync::CancellationToken;
use transport_nostr::{MarmotRelayPlane, MarmotRelayPlaneAccountAdapter};
use transport_nostr_peeler::NostrTransportEvent;

use crate::notifications::{self, MAX_NOTIFICATION_TRIGGER_RELAYS};
use crate::{AppError, CursorPersistence, MarmotApp};

use super::{
    GroupPushTriggerSnapshot, PUSH_PUBLISH_CONCURRENCY, push_warning, same_trigger_endpoint,
};

/// Production retry backoff delays after Attempt 1 fails transiently.
/// Three retries (four total attempts) span ~11 seconds of backoff so brief
/// relay disconnects or rate limits recover while the wake is still fresh.
pub(crate) const TRIGGER_RETRY_BACKOFFS: [Duration; 3] = [
    Duration::from_secs(1),
    Duration::from_secs(3),
    Duration::from_secs(7),
];

/// Maximum age of a wake trigger from initial attempt start before retries
/// stop, even if retry attempts remain.
pub(crate) const TRIGGER_RETRY_FRESHNESS_TTL: Duration = Duration::from_secs(60);

/// Maximum time a background push-server `kind 10050` directory lookup may run.
pub(crate) const PUSH_SERVER_RELAY_LOOKUP_TIMEOUT: Duration = Duration::from_secs(15);

/// Minimum interval between background `kind 10050` refreshes for the same
/// push server after a lookup succeeds or observes an explicit empty list.
const PUSH_SERVER_RELAY_REFRESH_COOLDOWN: Duration = Duration::from_secs(60 * 60);

/// Minimum interval before retrying a failed or incomplete `kind 10050` lookup
/// for the same push server.
const PUSH_SERVER_RELAY_FAILURE_COOLDOWN: Duration = Duration::from_secs(5 * 60);

/// Maximum distinct push servers tracked in the process-wide lookup cooldown
/// table so hostile peer tokens cannot grow memory unboundedly.
const MAX_TRACKED_PUSH_SERVER_LOOKUPS: usize = 64;

/// Maximum queued trigger retries buffered on `AppClient` / `PushTriggerRuns`.
pub(crate) const MAX_PENDING_TRIGGER_RETRIES: usize = 16;

/// Maximum queued push-server `kind 10050` lookups buffered on `AppClient` /
/// `PushTriggerRuns`.
pub(crate) const MAX_PENDING_SERVER_LOOKUPS: usize = 8;

/// Terminal outcome of one [`PreparedTriggerRetry::run`] execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TriggerRetryOutcome {
    Succeeded,
    PermanentFailure,
    Exhausted,
    Expired,
    Cancelled,
}

/// Classification of a `kind 446` trigger publish error for retry admission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum TriggerPublishFailureClass {
    Permanent,
    Transient {
        permanent_endpoints: Vec<TransportEndpoint>,
    },
}

pub(super) fn is_permanent_trigger_endpoint_failure(failure: &TransportEndpointFailure) -> bool {
    matches!(
        failure.kind,
        TransportEndpointFailureKind::TerminalRejected | TransportEndpointFailureKind::NotExposed
    ) || failure.rejection_category == Some(TransportEndpointRejectionCategory::AuthRequired)
}

/// Decide whether a `kind 446` trigger publish error is transient and retryable.
///
/// Never retries `AccountUnlinked`, permanent validation/size errors, closed
/// transports, or endpoints that rejected the anonymous gift wrap with
/// `TerminalRejected`, `NotExposed`, or `AuthRequired` (push triggers never
/// authenticate with NIP-42, mdk#4428).
pub(crate) fn classify_trigger_publish_error(error: &AppError) -> TriggerPublishFailureClass {
    match error {
        AppError::Transport(TransportAdapterError::Backend(_)) => {
            TriggerPublishFailureClass::Transient {
                permanent_endpoints: Vec::new(),
            }
        }
        AppError::Transport(TransportAdapterError::PublishEndpoints(failure)) => {
            if failure.endpoint_failures.is_empty() {
                return TriggerPublishFailureClass::Transient {
                    permanent_endpoints: Vec::new(),
                };
            }
            let mut transient_endpoints = Vec::new();
            let mut candidate_permanent = Vec::new();
            for endpoint_failure in &failure.endpoint_failures {
                if is_permanent_trigger_endpoint_failure(endpoint_failure) {
                    candidate_permanent.push(&endpoint_failure.endpoint);
                } else {
                    transient_endpoints.push(&endpoint_failure.endpoint);
                }
            }
            if transient_endpoints.is_empty() {
                return TriggerPublishFailureClass::Permanent;
            }
            let mut permanent_endpoints: Vec<TransportEndpoint> = Vec::new();
            for endpoint in candidate_permanent {
                if !transient_endpoints
                    .iter()
                    .any(|transient| same_trigger_endpoint(transient, endpoint))
                    && !permanent_endpoints
                        .iter()
                        .any(|existing| same_trigger_endpoint(existing, endpoint))
                {
                    permanent_endpoints.push(endpoint.clone());
                }
            }
            TriggerPublishFailureClass::Transient {
                permanent_endpoints,
            }
        }
        _ => TriggerPublishFailureClass::Permanent,
    }
}

/// Resolved endpoints for publishing `kind 446` triggers to one push server.
pub(crate) struct ResolvedTriggerEndpoints {
    pub(crate) endpoints: Vec<TransportEndpoint>,
    /// Subset of `endpoints` listed in the push server's `kind 10050` inbox
    /// relays, used to confirm delivery to a server-listed relay when only a
    /// non-10050 token `relay_hint` acknowledges the initial race.
    pub(crate) server_inbox_endpoints: Vec<TransportEndpoint>,
    pub(crate) safe_hints: Vec<String>,
}

/// Resolve safe, deduplicated target endpoints for `server_pubkey_hex` by
/// merging token `relay_hint`s (prioritized first) with the push server's
/// cached `kind 10050` NIP-17 inbox relays from the user directory.
pub(crate) fn resolve_notification_trigger_endpoints(
    app: &MarmotApp,
    relay_plane: &MarmotRelayPlane,
    server_pubkey_hex: &str,
    record_relay_hints: &[String],
) -> Result<ResolvedTriggerEndpoints, AppError> {
    let has_non_empty_hint = record_relay_hints
        .iter()
        .any(|hint| !hint.trim().is_empty());
    let server_inbox_relays = match app
        .directory()
        .directory_entry_for_account_id(server_pubkey_hex)
    {
        Ok(Some(entry)) => entry.relay_lists.inbox.relays,
        Ok(None) => Vec::new(),
        Err(err) if has_non_empty_hint => {
            let app_err = AppError::from(err);
            push_warning(
                "resolve_notification_trigger_endpoints",
                &app_err,
                "push server kind-10050 directory read failed; falling back to token relay hints",
            );
            Vec::new()
        }
        Err(err) => return Err(err.into()),
    };

    let safe_hints = app
        .retain_safe_discovered_endpoints(
            record_relay_hints
                .iter()
                .cloned()
                .map(TransportEndpoint)
                .collect(),
            "notification trigger relay hints",
        )
        .into_iter()
        .map(|endpoint| endpoint.0)
        .collect::<Vec<_>>();
    let safe_inboxes = app
        .retain_safe_discovered_endpoints(
            server_inbox_relays
                .into_iter()
                .map(TransportEndpoint)
                .collect(),
            "notification trigger server inbox relays",
        )
        .into_iter()
        .map(|endpoint| endpoint.0)
        .collect::<Vec<_>>();

    let merged = notifications::select_notification_trigger_relays(&safe_hints, &safe_inboxes)
        .into_iter()
        .map(TransportEndpoint)
        .collect::<Vec<_>>();
    let endpoints = relay_plane
        .sanitize_relay_endpoints(merged, "notification trigger publish")
        .map_err(|err| AppError::Transport(TransportAdapterError::Publish(err)))?;
    let server_inboxes = if safe_inboxes.is_empty() {
        Vec::new()
    } else {
        let capped_inboxes = notifications::select_notification_trigger_relays(&[], &safe_inboxes)
            .into_iter()
            .map(TransportEndpoint)
            .collect::<Vec<_>>();
        relay_plane
            .sanitize_relay_endpoints(capped_inboxes, "notification trigger server inbox relays")
            .unwrap_or_default()
    };
    let server_inbox_endpoints = endpoints
        .iter()
        .filter(|endpoint| {
            server_inboxes
                .iter()
                .any(|inbox| same_trigger_endpoint(endpoint, inbox))
        })
        .cloned()
        .collect::<Vec<_>>();
    Ok(ResolvedTriggerEndpoints {
        endpoints,
        server_inbox_endpoints,
        safe_hints,
    })
}

#[derive(Clone, Copy, Debug)]
struct ServerLookupEntry {
    in_flight: bool,
    next_due_at: TokioInstant,
    last_touched: TokioInstant,
}

/// Process-local cooldown and in-flight dedup registry for push-server
/// `kind 10050` inbox relay lookups, shared across accounts and reconnects.
#[derive(Debug)]
pub(crate) struct PushServerRelayLookupRegistry {
    entries: HashMap<String, ServerLookupEntry>,
    completions: tokio::sync::watch::Sender<u64>,
}

impl Default for PushServerRelayLookupRegistry {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            completions: tokio::sync::watch::channel(0).0,
        }
    }
}

impl PushServerRelayLookupRegistry {
    pub(crate) fn subscribe_completions(&self) -> tokio::sync::watch::Receiver<u64> {
        self.completions.subscribe()
    }

    pub(crate) fn is_in_flight(&self, server_pubkey_hex: &str) -> bool {
        self.entries
            .get(server_pubkey_hex)
            .is_some_and(|entry| entry.in_flight)
    }

    fn try_claim_at(&mut self, server_pubkey_hex: &str, now: TokioInstant) -> bool {
        if let Some(entry) = self.entries.get_mut(server_pubkey_hex) {
            if entry.in_flight || now < entry.next_due_at {
                return false;
            }
            entry.in_flight = true;
            entry.last_touched = now;
            return true;
        }
        if self.entries.len() >= MAX_TRACKED_PUSH_SERVER_LOOKUPS {
            let oldest_idle = self
                .entries
                .iter()
                .filter(|(_, entry)| !entry.in_flight)
                .min_by_key(|(_, entry)| entry.last_touched)
                .map(|(key, _)| key.clone());
            let Some(evict_key) = oldest_idle else {
                return false;
            };
            self.entries.remove(&evict_key);
        }
        self.entries.insert(
            server_pubkey_hex.to_owned(),
            ServerLookupEntry {
                in_flight: true,
                next_due_at: now,
                last_touched: now,
            },
        );
        true
    }

    fn finish_claim(
        &mut self,
        server_pubkey_hex: &str,
        succeeded: bool,
        cancelled: bool,
        now: TokioInstant,
    ) {
        if cancelled {
            self.entries.remove(server_pubkey_hex);
            self.completions
                .send_modify(|count| *count = count.wrapping_add(1));
            return;
        }
        let cooldown = if succeeded {
            PUSH_SERVER_RELAY_REFRESH_COOLDOWN
        } else {
            PUSH_SERVER_RELAY_FAILURE_COOLDOWN
        };
        self.entries.insert(
            server_pubkey_hex.to_owned(),
            ServerLookupEntry {
                in_flight: false,
                next_due_at: now + cooldown,
                last_touched: now,
            },
        );
        self.completions
            .send_modify(|count| *count = count.wrapping_add(1));
    }
}

/// Releases an in-flight `kind 10050` lookup claim even if its task is aborted
/// or dropped during shutdown, unlink, or client replacement.
pub(crate) struct LookupClaimGuard {
    registry: Arc<Mutex<PushServerRelayLookupRegistry>>,
    server_pubkey_hex: String,
    settled: bool,
}

impl LookupClaimGuard {
    fn finish(mut self, succeeded: bool, cancelled: bool) {
        self.settled = true;
        self.registry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .finish_claim(
                &self.server_pubkey_hex,
                succeeded,
                cancelled,
                TokioInstant::now(),
            );
    }
}

impl Drop for LookupClaimGuard {
    fn drop(&mut self) {
        if !self.settled {
            self.registry
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .finish_claim(&self.server_pubkey_hex, false, true, TokioInstant::now());
        }
    }
}

/// Opportunistic, bounded lookup of a push server's `kind 10050` inbox relays.
/// Holds no client borrow or account SQLite handle (mdk#3466 T1/T2).
pub(crate) struct PushServerRelayLookup {
    app: MarmotApp,
    account_id_hex: String,
    server_pubkey_hex: String,
    safe_hints: Vec<String>,
    guard: LookupClaimGuard,
}

impl PushServerRelayLookup {
    pub(crate) fn server_pubkey_hex(&self) -> &str {
        &self.server_pubkey_hex
    }

    pub(crate) async fn run(self, cancel: CancellationToken) {
        let Self {
            app,
            account_id_hex,
            server_pubkey_hex,
            safe_hints,
            guard,
        } = self;
        if cancel.is_cancelled() || app.account_publishing_stopped(&account_id_hex) {
            guard.finish(false, true);
            return;
        }
        let directory = app.directory();
        let mut discovery_candidates = directory.directory_source_relays(&[]);
        discovery_candidates.extend(safe_hints.into_iter().map(TransportEndpoint));
        let mut discovery_relays = app.retain_safe_discovered_endpoints(
            discovery_candidates,
            "push server kind-10050 discovery",
        );
        discovery_relays.truncate(MAX_NOTIFICATION_TRIGGER_RELAYS);
        if discovery_relays.is_empty() {
            guard.finish(false, false);
            return;
        }
        let resolve = tokio::time::timeout(
            PUSH_SERVER_RELAY_LOOKUP_TIMEOUT,
            directory.resolve_account_relay_list_status_for_account_id(
                &server_pubkey_hex,
                discovery_relays,
            ),
        );
        let outcome = tokio::select! {
            biased;
            () = cancel.cancelled() => None,
            result = resolve => Some(result),
        };
        let Some(result) = outcome else {
            guard.finish(false, true);
            return;
        };
        let succeeded = matches!(
            result,
            Ok(Ok(_) | Err(nostr_directory::error::DirectoryError::MissingRelayLists(_)))
        );
        guard.finish(succeeded, false);
    }
}

/// Initial scheduling mode for one [`PreparedTriggerRetry`].
pub(crate) enum TriggerRetryMode {
    /// Attempt 1 ran and failed transiently; wait for the retry backoff
    /// schedule while skipping endpoints that returned permanent rejections.
    AfterTransientFailure {
        permanently_failed_endpoints: Vec<TransportEndpoint>,
    },
    /// Attempt 1 had no reachable endpoints while push-server `kind 10050`
    /// discovery is in flight; wait for discovery to finish (bounded by the
    /// freshness deadline) before running Attempt 1 and any subsequent retries.
    AwaitingServerDiscovery,
    /// Attempt 1 acknowledged only on a non-10050 token `relay_hint`; perform
    /// one bounded off-lane confirmation send (`SERVER_INBOX_CONFIRM_TIMEOUT`,
    /// capped by freshness deadline and cancellation) to `remaining_inboxes`
    /// without blocking the serialized account worker lane.
    ConfirmServerInbox {
        remaining_inboxes: Vec<TransportEndpoint>,
    },
}

enum PreparedTriggerSchedule {
    AfterTransientFailure,
    AwaitingServerDiscovery,
    ConfirmServerInbox(Vec<TransportEndpoint>),
}

/// One pre-signed `kind 1059` (`kind 446`) gift-wrap chunk awaiting bounded
/// background retry or server-inbox confirmation off the worker lane.
pub(crate) struct PreparedTriggerRetry {
    app: MarmotApp,
    adapter: MarmotRelayPlaneAccountAdapter,
    relay_plane: MarmotRelayPlane,
    account_id_hex: String,
    server_pubkey_hex: String,
    record_relay_hints: Arc<[String]>,
    event: NostrTransportEvent,
    permanently_failed_endpoints: Vec<TransportEndpoint>,
    schedule: PreparedTriggerSchedule,
    deadline: TokioInstant,
}

impl PreparedTriggerRetry {
    pub(crate) fn is_expired(&self, now: TokioInstant) -> bool {
        now >= self.deadline
    }

    /// Wait until any in-flight `kind 10050` lookup for this push server
    /// completes (or is evicted/cancelled), bounded by `self.deadline` and
    /// `cancel`, without consuming publish retry attempts.
    async fn wait_for_in_flight_discovery(
        &self,
        cancel: &CancellationToken,
    ) -> Option<TriggerRetryOutcome> {
        let (mut in_flight, mut completions) = {
            let registry = self
                .app
                .inner
                .push_server_relay_lookups
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            (
                registry.is_in_flight(&self.server_pubkey_hex),
                registry.subscribe_completions(),
            )
        };
        while in_flight {
            if cancel.is_cancelled() || self.app.account_publishing_stopped(&self.account_id_hex) {
                return Some(TriggerRetryOutcome::Cancelled);
            }
            let remaining = self.deadline.saturating_duration_since(TokioInstant::now());
            if remaining.is_zero() {
                return Some(TriggerRetryOutcome::Expired);
            }
            tokio::select! {
                biased;
                () = cancel.cancelled() => return Some(TriggerRetryOutcome::Cancelled),
                () = tokio::time::sleep(remaining) => return Some(TriggerRetryOutcome::Expired),
                changed = completions.changed() => {
                    if changed.is_err() {
                        break;
                    }
                }
            }
            in_flight = self
                .app
                .inner
                .push_server_relay_lookups
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .is_in_flight(&self.server_pubkey_hex);
        }
        None
    }

    fn is_discovery_in_flight(&self) -> bool {
        self.app
            .inner
            .push_server_relay_lookups
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_in_flight(&self.server_pubkey_hex)
    }

    fn resolve_retry_endpoints(
        &self,
    ) -> Result<(Vec<TransportEndpoint>, Vec<TransportEndpoint>), AppError> {
        let resolved = resolve_notification_trigger_endpoints(
            &self.app,
            &self.relay_plane,
            &self.server_pubkey_hex,
            &self.record_relay_hints,
        )?;
        let is_permanently_failed = |endpoint: &TransportEndpoint| {
            self.permanently_failed_endpoints
                .iter()
                .any(|failed| same_trigger_endpoint(endpoint, failed))
        };
        let endpoints = resolved
            .endpoints
            .into_iter()
            .filter(|endpoint| !is_permanently_failed(endpoint))
            .collect();
        let server_inbox_endpoints = resolved
            .server_inbox_endpoints
            .into_iter()
            .filter(|endpoint| !is_permanently_failed(endpoint))
            .collect();
        Ok((endpoints, server_inbox_endpoints))
    }

    /// Run a single publish attempt. Returns `Some(outcome)` when retry work
    /// should stop, or `None` when a transient failure occurred and another
    /// backoff retry should be attempted.
    async fn attempt_once(&mut self, cancel: &CancellationToken) -> Option<TriggerRetryOutcome> {
        if cancel.is_cancelled() || self.app.account_publishing_stopped(&self.account_id_hex) {
            return Some(TriggerRetryOutcome::Cancelled);
        }
        let (mut endpoints, mut server_inbox_endpoints) = match self.resolve_retry_endpoints() {
            Ok(resolved) => resolved,
            Err(err) => {
                push_warning(
                    "retry_notification_trigger",
                    &err,
                    "notification trigger retry stopped: relay resolution failed",
                );
                return Some(TriggerRetryOutcome::PermanentFailure);
            }
        };
        if endpoints.is_empty() {
            // If a background `kind 10050` discovery lookup is still in flight
            // (for example, all hinted relays failed permanently while
            // discovery is still running), wait for it before giving up.
            if let Some(outcome) = self.wait_for_in_flight_discovery(cancel).await {
                return Some(outcome);
            }
            (endpoints, server_inbox_endpoints) = match self.resolve_retry_endpoints() {
                Ok(resolved) => resolved,
                Err(err) => {
                    push_warning(
                        "retry_notification_trigger",
                        &err,
                        "notification trigger retry stopped: relay resolution failed",
                    );
                    return Some(TriggerRetryOutcome::PermanentFailure);
                }
            };
            if endpoints.is_empty() {
                tracing::warn!(
                    target: "marmot_app::push",
                    method = "retry_notification_trigger",
                    "notification trigger retry stopped: no reachable relay endpoints"
                );
                return Some(TriggerRetryOutcome::PermanentFailure);
            }
        }
        let remaining = self.deadline.saturating_duration_since(TokioInstant::now());
        if remaining.is_zero() {
            return Some(TriggerRetryOutcome::Expired);
        }
        let observation = self.app.inner.product_analytics.begin(
            crate::ProductFamily::Notification,
            "trigger",
            crate::ProductUnit::Attempt,
        );
        let publish_fut = super::publish_trigger_gift_wrap_on_adapter(
            &self.adapter,
            &endpoints,
            &server_inbox_endpoints,
            &self.event,
        );
        let result = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                drop(observation);
                return Some(TriggerRetryOutcome::Cancelled);
            }
            timed = tokio::time::timeout(remaining, publish_fut) => match timed {
                Ok(result) => result,
                Err(_) => {
                    if let Some(observation) = observation {
                        observation.finish("failure");
                    }
                    return Some(TriggerRetryOutcome::Expired);
                }
            }
        };
        if let Some(observation) = observation {
            observation.finish(if result.is_ok() {
                "confirmed"
            } else {
                "failure"
            });
        }
        match result {
            Ok(_) => Some(TriggerRetryOutcome::Succeeded),
            Err(err) => {
                if self.app.account_publishing_stopped(&self.account_id_hex) {
                    return Some(TriggerRetryOutcome::Cancelled);
                }
                match classify_trigger_publish_error(&err) {
                    TriggerPublishFailureClass::Permanent => {
                        push_warning(
                            "retry_notification_trigger",
                            &err,
                            "notification trigger retry stopped on permanent failure",
                        );
                        Some(TriggerRetryOutcome::PermanentFailure)
                    }
                    TriggerPublishFailureClass::Transient {
                        permanent_endpoints,
                    } => {
                        for endpoint in permanent_endpoints {
                            if !self
                                .permanently_failed_endpoints
                                .iter()
                                .any(|existing| same_trigger_endpoint(existing, &endpoint))
                            {
                                self.permanently_failed_endpoints.push(endpoint);
                            }
                        }
                        push_warning(
                            "retry_notification_trigger",
                            &err,
                            "notification trigger retry failed",
                        );
                        None
                    }
                }
            }
        }
    }

    pub(crate) async fn run(mut self, cancel: CancellationToken) -> TriggerRetryOutcome {
        match std::mem::replace(
            &mut self.schedule,
            PreparedTriggerSchedule::AfterTransientFailure,
        ) {
            PreparedTriggerSchedule::ConfirmServerInbox(inboxes) => {
                if cancel.is_cancelled()
                    || self.app.account_publishing_stopped(&self.account_id_hex)
                {
                    return TriggerRetryOutcome::Cancelled;
                }
                let remaining = self.deadline.saturating_duration_since(TokioInstant::now());
                if remaining.is_zero() {
                    return TriggerRetryOutcome::Expired;
                }
                let timeout = remaining.min(super::SERVER_INBOX_CONFIRM_TIMEOUT);
                let publish_fut = super::publish_anonymous_gift_wrap_on_adapter(
                    &self.adapter,
                    &inboxes,
                    &self.event,
                );
                let timed = tokio::select! {
                    biased;
                    () = cancel.cancelled() => return TriggerRetryOutcome::Cancelled,
                    timed = tokio::time::timeout(timeout, publish_fut) => timed,
                };
                return match timed {
                    Ok(Ok(_)) => TriggerRetryOutcome::Succeeded,
                    Ok(Err(err)) => {
                        if self.app.account_publishing_stopped(&self.account_id_hex) {
                            return TriggerRetryOutcome::Cancelled;
                        }
                        push_warning(
                            "confirm_notification_trigger_server_inbox",
                            &err,
                            "notification trigger hint acknowledged but server inbox follow-up failed",
                        );
                        TriggerRetryOutcome::PermanentFailure
                    }
                    Err(_) => {
                        tracing::warn!(
                            target: "marmot_app::notifications",
                            method = "confirm_notification_trigger_server_inbox",
                            "notification trigger hint acknowledged but server inbox follow-up timed out",
                        );
                        TriggerRetryOutcome::Expired
                    }
                };
            }
            PreparedTriggerSchedule::AwaitingServerDiscovery => {
                if let Some(outcome) = self.wait_for_in_flight_discovery(&cancel).await {
                    return outcome;
                }
                if let Some(outcome) = self.attempt_once(&cancel).await {
                    return outcome;
                }
            }
            PreparedTriggerSchedule::AfterTransientFailure => {}
        }
        for (index, delay) in TRIGGER_RETRY_BACKOFFS.into_iter().enumerate() {
            let is_final = index + 1 == TRIGGER_RETRY_BACKOFFS.len();
            let now = TokioInstant::now();
            if now >= self.deadline {
                return TriggerRetryOutcome::Expired;
            }
            if now
                .checked_add(delay)
                .is_none_or(|wake_at| wake_at >= self.deadline)
            {
                // Reserve the final attempt for a newly discovered server
                // kind-10050 route while discovery is pending and the wake is
                // still fresh.
                if is_final && self.is_discovery_in_flight() {
                    if let Some(outcome) = self.wait_for_in_flight_discovery(&cancel).await {
                        return outcome;
                    }
                    if let Some(outcome) = self.attempt_once(&cancel).await {
                        return outcome;
                    }
                    return TriggerRetryOutcome::Exhausted;
                }
                return TriggerRetryOutcome::Expired;
            }
            tokio::select! {
                biased;
                () = cancel.cancelled() => return TriggerRetryOutcome::Cancelled,
                () = tokio::time::sleep(delay) => {}
            }
            // If this is the final retry and push-server kind-10050 discovery
            // is still pending (for example, a fast-failing hint exhausted
            // retries 1 and 2 before a 12-15s or queued lookup finished), wait
            // within the freshness deadline so the newly discovered route gets
            // the final attempt.
            if is_final
                && self.is_discovery_in_flight()
                && let Some(outcome) = self.wait_for_in_flight_discovery(&cancel).await
            {
                return outcome;
            }
            if let Some(outcome) = self.attempt_once(&cancel).await {
                return outcome;
            }
        }
        TriggerRetryOutcome::Exhausted
    }
}

fn push_bounded_retry(queue: &mut VecDeque<PreparedTriggerRetry>, retry: PreparedTriggerRetry) {
    let now = TokioInstant::now();
    queue.retain(|item| !item.is_expired(now));
    if retry.is_expired(now) {
        return;
    }
    while queue.len() >= MAX_PENDING_TRIGGER_RETRIES {
        queue.pop_front();
    }
    queue.push_back(retry);
}

fn push_bounded_lookup(queue: &mut VecDeque<PushServerRelayLookup>, lookup: PushServerRelayLookup) {
    while queue.len() >= MAX_PENDING_SERVER_LOOKUPS {
        queue.pop_front();
    }
    queue.push_back(lookup);
}

/// One group's wake, chosen by the account worker and waiting for attempt 1
/// beside it.
pub(crate) struct PendingWake {
    group_id: GroupId,
    publisher: TriggerPublisher,
    snapshot: GroupPushTriggerSnapshot,
    /// The app event ids of the accepted sends it announces, whose fanouts
    /// stay until [`Self::end`]. A committed group change names none.
    sends: Vec<String>,
    /// What the client that [`Self::unbind`] left knew acknowledged of `sends`.
    acknowledged: Vec<marmot_session::PublishedApplicationMessage>,
    /// Its place among all wakes chosen, or that of the first one it took the
    /// devices of.
    pub(crate) chosen: u64,
    /// Holds `MarmotAppInner::unsent_push_wakes` open until attempt 1 has
    /// ended or was cancelled. `None` for a resumed send's wake, which no
    /// command of this run answered for.
    unsent: Option<watch::Receiver<()>>,
}

impl PendingWake {
    pub(super) fn new(
        group_id: GroupId,
        publisher: TriggerPublisher,
        snapshot: GroupPushTriggerSnapshot,
        sends: Vec<String>,
    ) -> Self {
        static CHOSEN: AtomicU64 = AtomicU64::new(0);
        Self {
            unsent: Some(publisher.app.inner.unsent_push_wakes.subscribe()),
            group_id,
            publisher,
            snapshot,
            sends,
            acknowledged: Vec::new(),
            chosen: CHOSEN.fetch_add(1, Ordering::Relaxed),
        }
    }

    /// The wake of a send whose fanout was resumed: [`Self::unsent`] ignores it.
    pub(super) fn resumed(self) -> Self {
        Self {
            unsent: None,
            ..self
        }
    }

    /// Make attempt 1. A cancelled one leaves no follow-up work.
    pub(crate) async fn run(self, cancel: CancellationToken) -> (Self, Option<TriggerFollowUp>) {
        let follow_up = tokio::select! {
            biased;
            _ = cancel.cancelled() => None,
            follow_up = self.publisher.publish_best_effort(self.snapshot.clone()) => Some(follow_up),
        };
        (self, follow_up)
    }

    /// Attempt 1 has ended, so no restart needs to make it any more.
    pub(crate) fn end(self, client: &mut super::AppClient) {
        client.release_message_wakes(&self.group_id, &self.sends);
    }

    /// Take along what `client`, about to be replaced, knows of the sends.
    pub(crate) fn unbind(&mut self, client: &super::AppClient) {
        self.acknowledged = client
            .runtime
            .held_acknowledgements(&self.group_id, &self.sends);
    }

    /// Continue on the client that replaced the one [`Self::unbind`] left.
    pub(crate) fn rebind(&mut self, client: &mut super::AppClient) {
        // Kept: a client that fails to open is dropped, and the next one needs
        // them too.
        client.adopt_message_wake(&self.group_id, &self.sends, &self.acknowledged);
        self.publisher = client.trigger_publisher();
    }
}

#[cfg(test)]
impl PendingWake {
    /// The wake of a change in `group` for `devices`, each a member and a token.
    pub(crate) fn for_devices(
        client: &super::AppClient,
        group: &GroupId,
        devices: &[(&str, u8)],
    ) -> Self {
        let v1_tokens = devices
            .iter()
            .map(|(member, token)| notifications::GroupPushTokenRecord {
                group_id_hex: hex::encode(group.as_slice()),
                member_id_hex: (*member).to_owned(),
                leaf_index: 1,
                platform: notifications::PushPlatform::Apns,
                token_fingerprint: format!("device-{token}"),
                server_pubkey_hex:
                    "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798".to_owned(),
                relay_hint: Some("wss://push.example".to_owned()),
                encrypted_token: vec![*token; notifications::PUSH_ENCRYPTED_TOKEN_LEN],
                owner_ts: 1,
                owner_sig: String::new(),
                updated_at_ms: 1,
            })
            .collect();
        let snapshot = GroupPushTriggerSnapshot {
            v2_tokens: Vec::new(),
            v1_tokens,
        };
        Self::new(
            group.clone(),
            client.trigger_publisher(),
            snapshot,
            Vec::new(),
        )
    }

    /// Each member it wakes and the token it uses, sorted.
    pub(crate) fn devices(&self) -> Vec<(&str, u8)> {
        let tokens = self.snapshot.v1_tokens.iter();
        let mut devices: Vec<_> = tokens
            .map(|token| (token.member_id_hex.as_str(), token.encrypted_token[0]))
            .collect();
        devices.sort_unstable();
        devices
    }
}

/// Queue `wake`, which the worker chose after every wake in `queue`. One of the
/// same group that has not started takes its devices instead, so a stalled push
/// relay leaves at most one waiting wake per group, and no device loses its own.
pub(crate) fn queue_wake(queue: &mut VecDeque<PendingWake>, wake: PendingWake) {
    match queue
        .iter_mut()
        .find(|waiting| waiting.group_id == wake.group_id)
    {
        Some(waiting) => {
            waiting.snapshot.merge(wake.snapshot);
            waiting.sends.extend(wake.sends);
            waiting.unsent = waiting.unsent.take().or(wake.unsent);
        }
        None => queue.push_back(wake),
    }
}

/// Per-`AppClient` buffer of detached wakes, trigger retries and server
/// `kind 10050` lookups waiting for the managed account worker to adopt them.
#[derive(Default)]
pub(crate) struct PushTriggerState {
    pub(crate) detached: bool,
    pending_wakes: VecDeque<PendingWake>,
    pending_retries: VecDeque<PreparedTriggerRetry>,
    pending_lookups: VecDeque<PushServerRelayLookup>,
}

impl PushTriggerState {
    pub(crate) fn queue_wake(&mut self, wake: PendingWake) {
        queue_wake(&mut self.pending_wakes, wake);
    }

    pub(crate) fn queue_retry(&mut self, retry: PreparedTriggerRetry) {
        push_bounded_retry(&mut self.pending_retries, retry);
    }

    pub(crate) fn queue_lookup(&mut self, lookup: PushServerRelayLookup) {
        push_bounded_lookup(&mut self.pending_lookups, lookup);
    }

    pub(crate) fn take_pending_retries(&mut self) -> Vec<PreparedTriggerRetry> {
        self.pending_retries.drain(..).collect()
    }

    pub(crate) fn take_pending_lookups(&mut self) -> Vec<PushServerRelayLookup> {
        self.pending_lookups.drain(..).collect()
    }
}

/// Bounded follow-up collector populated during Attempt 1 of a best-effort
/// trigger publish so large groups never accumulate unbounded retry vectors.
#[derive(Default)]
pub(crate) struct TriggerFollowUp {
    pub(crate) retries: VecDeque<PreparedTriggerRetry>,
    pub(crate) lookups: VecDeque<PushServerRelayLookup>,
}

impl TriggerFollowUp {
    pub(crate) fn push_retry(&mut self, retry: PreparedTriggerRetry) {
        push_bounded_retry(&mut self.retries, retry);
    }

    pub(crate) fn push_lookup(&mut self, lookup: PushServerRelayLookup) {
        push_bounded_lookup(&mut self.lookups, lookup);
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.retries.is_empty() && self.lookups.is_empty()
    }
}

/// What publishing `kind 446` triggers needs from an `AppClient`. It borrows
/// no client, so attempt 1 can run beside the account worker (T1/T2).
pub(crate) struct TriggerPublisher {
    pub(super) app: MarmotApp,
    pub(super) adapter: MarmotRelayPlaneAccountAdapter,
    pub(super) relay_plane: MarmotRelayPlane,
    pub(super) account_label: String,
    pub(super) device_unlinked: bool,
    /// Whether follow-up work goes to the account worker's `PushTriggerRuns`.
    pub(super) detached: bool,
}

impl TriggerPublisher {
    pub(crate) fn try_claim_push_server_relay_lookup(
        &self,
        account_id_hex: &str,
        server_pubkey_hex: &str,
        safe_hints: Vec<String>,
    ) -> Option<PushServerRelayLookup> {
        if self.device_unlinked
            || self.app.cursor_persistence() == CursorPersistence::Frozen
            || self.app.account_publishing_stopped(account_id_hex)
        {
            return None;
        }
        let claimed = self
            .app
            .inner
            .push_server_relay_lookups
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .try_claim_at(server_pubkey_hex, TokioInstant::now());
        if !claimed {
            return None;
        }
        Some(PushServerRelayLookup {
            app: self.app.clone(),
            account_id_hex: account_id_hex.to_owned(),
            server_pubkey_hex: server_pubkey_hex.to_owned(),
            safe_hints,
            guard: LookupClaimGuard {
                registry: self.app.inner.push_server_relay_lookups.clone(),
                server_pubkey_hex: server_pubkey_hex.to_owned(),
                settled: false,
            },
        })
    }

    pub(crate) fn prepare_trigger_retry(
        &self,
        account_id_hex: &str,
        server_pubkey_hex: &str,
        record_relay_hints: Arc<[String]>,
        event: NostrTransportEvent,
        mode: TriggerRetryMode,
        started_at: TokioInstant,
    ) -> PreparedTriggerRetry {
        let (permanently_failed_endpoints, schedule) = match mode {
            TriggerRetryMode::AfterTransientFailure {
                permanently_failed_endpoints,
            } => {
                let mut deduped: Vec<TransportEndpoint> = Vec::new();
                for endpoint in permanently_failed_endpoints {
                    if !deduped
                        .iter()
                        .any(|existing| same_trigger_endpoint(existing, &endpoint))
                    {
                        deduped.push(endpoint);
                    }
                }
                (deduped, PreparedTriggerSchedule::AfterTransientFailure)
            }
            TriggerRetryMode::AwaitingServerDiscovery => {
                (Vec::new(), PreparedTriggerSchedule::AwaitingServerDiscovery)
            }
            TriggerRetryMode::ConfirmServerInbox { remaining_inboxes } => (
                Vec::new(),
                PreparedTriggerSchedule::ConfirmServerInbox(remaining_inboxes),
            ),
        };
        PreparedTriggerRetry {
            app: self.app.clone(),
            adapter: self.adapter.clone(),
            relay_plane: self.relay_plane.clone(),
            account_id_hex: account_id_hex.to_owned(),
            server_pubkey_hex: server_pubkey_hex.to_owned(),
            record_relay_hints,
            event,
            permanently_failed_endpoints,
            schedule,
            deadline: started_at + TRIGGER_RETRY_FRESHNESS_TTL,
        }
    }
}

impl super::AppClient {
    /// Have best-effort `kind 446` triggers, their retries and opportunistic
    /// server `kind 10050` lookups hand off to the managed account worker
    /// rather than run inline on the serialized command lane.
    pub(crate) fn detach_push_triggers(&mut self) {
        self.push_triggers.detached = true;
    }

    pub(crate) fn take_pending_push_wakes(&mut self) -> VecDeque<PendingWake> {
        std::mem::take(&mut self.push_triggers.pending_wakes)
    }

    pub(crate) fn take_pending_push_trigger_retries(&mut self) -> Vec<PreparedTriggerRetry> {
        self.push_triggers.take_pending_retries()
    }

    pub(crate) fn take_pending_push_server_lookups(&mut self) -> Vec<PushServerRelayLookup> {
        self.push_triggers.take_pending_lookups()
    }

    /// Hand off or run inline the follow-up work collected by Attempt 1.
    ///
    /// Managed workers queue retries and server `kind 10050` lookups onto
    /// `self.push_triggers` for immediate off-lane execution by
    /// `PushTriggerRuns`. Direct `AppClient` callers run retries (and any
    /// lookup needed by a retrying server) inline with bounded concurrency and
    /// leak zero detached tasks.
    pub(super) async fn finish_trigger_follow_up(&mut self, follow_up: TriggerFollowUp) {
        if follow_up.is_empty() {
            return;
        }
        if self.push_triggers.detached {
            for lookup in follow_up.lookups {
                self.push_triggers.queue_lookup(lookup);
            }
            for retry in follow_up.retries {
                self.push_triggers.queue_retry(retry);
            }
            return;
        }
        if follow_up.retries.is_empty() {
            // Direct `AppClient` succeeded on Attempt 1: drop unused lookup
            // claims so we neither block the caller nor spawn detached tasks.
            return;
        }
        let retrying_servers = follow_up
            .retries
            .iter()
            .map(|retry| retry.server_pubkey_hex.clone())
            .collect::<HashSet<_>>();
        let inline_lookups = follow_up
            .lookups
            .into_iter()
            .filter(|lookup| retrying_servers.contains(lookup.server_pubkey_hex()))
            .collect::<Vec<_>>();
        let cancel = CancellationToken::new();
        let retry_cancel = cancel.clone();
        let run_retries = async move {
            let mut pending = follow_up.retries.into_iter();
            let mut running = FuturesUnordered::new();
            loop {
                while running.len() < PUSH_PUBLISH_CONCURRENCY {
                    let Some(retry) = pending.next() else {
                        break;
                    };
                    let token = retry_cancel.clone();
                    running.push(async move {
                        let _ = retry.run(token).await;
                    });
                }
                if running.next().await.is_none() {
                    break;
                }
            }
        };
        if inline_lookups.is_empty() {
            run_retries.await;
        } else {
            let lookup_cancel = cancel.clone();
            let run_lookups = async move {
                let mut running = FuturesUnordered::new();
                for lookup in inline_lookups {
                    let token = lookup_cancel.clone();
                    running.push(lookup.run(token));
                }
                while running.next().await.is_some() {}
            };
            tokio::pin!(run_retries);
            tokio::pin!(run_lookups);
            // Stop waiting on lookups as soon as all retries finish so a slow
            // discovery relay never delays a direct caller past retry completion.
            let mut lookups_done = false;
            loop {
                tokio::select! {
                    biased;
                    () = &mut run_retries => {
                        cancel.cancel();
                        break;
                    }
                    () = &mut run_lookups, if !lookups_done => {
                        lookups_done = true;
                    }
                }
            }
        }
    }
}

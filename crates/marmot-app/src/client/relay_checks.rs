//! The account's relay health check on the writer: what a check dials
//! (allowed inbox relays + allowed NIP-65-only relays) and with which signer,
//! the task that runs it beside the writer, and merging/persisting its
//! established observations into `app-cache.sqlite3`.
//!
//! A check task holds the relay plane, the target relays and the signer the
//! client already holds, nothing else of the client (mdk#3466 T1). It belongs
//! to the client that started it: the worker cancels it before replacing that
//! client, and cancels and waits for it before it returns
//! (`runtime::account_worker::relay_checks`). Dropped unended, a check aborts
//! its task.

use std::collections::{BTreeMap, BTreeSet};

use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::AppClient;
use crate::AppError;
use crate::relay_health::{
    CheckMode, CheckTargets, MAX_CORROBORATION_RELAYS, RelayObservation, RunInputs, RunOutcome,
    run_relay_check,
};
use transport_nostr::{RelayEndpointPolicy, canonical_relay};

/// A check the writer began: its target relays and what its task needs.
pub(crate) struct InboxCheckStart {
    targets: CheckTargets,
    inputs: RunInputs,
}

impl InboxCheckStart {
    pub(crate) fn has_inbox(&self) -> bool {
        self.targets.has_inbox()
    }

    /// Run the check beside the writer, until it ends or `cancel` is
    /// cancelled.
    pub(crate) fn spawn(self, cancel: CancellationToken) -> RunningInboxCheck {
        let InboxCheckStart { targets, inputs } = self;
        let relays = targets.all_relays();
        let has_inbox = targets.has_inbox();
        let task = tokio::spawn(async move {
            tokio::select! {
                biased;
                () = cancel.cancelled() => None,
                outcome = run_relay_check(&targets, &inputs) => Some(outcome),
            }
        });
        RunningInboxCheck {
            relays,
            has_inbox,
            task,
        }
    }
}

/// A check running beside the writer. Dropped unended, its task is aborted.
pub(crate) struct RunningInboxCheck {
    relays: BTreeSet<String>,
    has_inbox: bool,
    task: JoinHandle<Option<RunOutcome>>,
}

impl Drop for RunningInboxCheck {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl RunningInboxCheck {
    pub(crate) fn relays(&self) -> &BTreeSet<String> {
        &self.relays
    }

    pub(crate) fn has_inbox(&self) -> bool {
        self.has_inbox
    }

    /// The check's outcome once its task ends; `None` when it was cancelled
    /// or its task failed. Cancel-safe until it returns; poll it no more
    /// after that.
    pub(crate) async fn result(&mut self) -> Option<RunOutcome> {
        (&mut self.task).await.ok().flatten()
    }

    pub(crate) fn is_finished(&self) -> bool {
        self.task.is_finished()
    }

    /// Wait for the task to end; cancel its token first to stop it.
    pub(crate) async fn end(mut self) {
        let _ = (&mut self.task).await;
    }
}

impl AppClient {
    /// A check of every allowed inbox relay (up to 16) and allowed NIP-65-only
    /// relay (up to 16) of account `label`, plus policy-allowed deployment
    /// default relays for online corroboration when zero account relays answer.
    /// - `CheckMode::Startup`: local-key accounts only (remote/host signers are
    ///   never checked automatically on startup).
    /// - `CheckMode::Manual`: uses the account's signer for inbox probes and
    ///   unauthenticated probes for NIP-65-only relays.
    /// - `CheckMode::Periodic`: full check for local keys; unauthenticated
    ///   reachability-only probes for external signers (never prompts NIP-46 or
    ///   Amber).
    pub(crate) fn begin_inbox_relay_check(
        &self,
        label: &str,
        mode: CheckMode,
    ) -> Result<Option<InboxCheckStart>, AppError> {
        let local_key = self.app.account_home().account(label)?.local_signing;
        if mode == CheckMode::Startup && !local_key {
            return Ok(None);
        }
        let targets = self.app.checkable_relays_for_account(label)?;
        if targets.is_empty() {
            return Ok(None);
        }
        let target_urls = targets.all_relays();
        let default_candidates = self
            .app
            .inner
            .relay_urls
            .iter()
            .map(|url| canonical_relay(url))
            .filter(|url| !target_urls.contains(url))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        let corroboration_relays = self
            .app
            .inner
            .relay_plane
            .classify_relay_endpoints(default_candidates)
            .into_iter()
            .filter(|classification| classification.policy == RelayEndpointPolicy::Allowed)
            .map(|classification| canonical_relay(&classification.endpoint))
            .take(MAX_CORROBORATION_RELAYS)
            .collect();
        let reachability_only_inbox = mode == CheckMode::Periodic && !local_key;
        Ok(Some(InboxCheckStart {
            targets,
            inputs: RunInputs {
                plane: self.relay_plane.clone(),
                account_id: self.adapter.account_id().clone(),
                account_id_hex: hex::encode(self.adapter.account_id().as_slice()),
                signer: self.transport_signer.clone(),
                local_key,
                reachability_only_inbox,
                corroboration_relays,
            },
        }))
    }

    /// Merge what a check established onto prior persisted + live observations,
    /// persist the updates in `app-cache.sqlite3`, and retain them on the writer.
    pub(crate) fn finish_inbox_relay_check(&mut self, label: &str, outcome: &RunOutcome) {
        let mut baseline = match self.app.load_relay_health_observations(label) {
            Ok(persisted) => persisted,
            Err(error) => {
                tracing::debug!(
                    target: "marmot_app::relay_health",
                    method = "finish_inbox_relay_check",
                    error_kind = error.privacy_safe_kind(),
                    "failed to load persisted relay health observations; using in-memory state"
                );
                BTreeMap::new()
            }
        };
        for (key, live) in &self.inbox_relay_checks {
            let replace = baseline
                .get(key)
                .is_none_or(|persisted| live.checked_at_unix >= persisted.checked_at_unix);
            if replace {
                baseline.insert(key.clone(), *live);
            }
        }
        let mut updated = BTreeMap::new();
        for (key, probe_outcome) in outcome {
            if let Some(merged) = RelayObservation::apply(baseline.get(key), *probe_outcome) {
                self.inbox_relay_checks.insert(key.clone(), merged);
                updated.insert(key.clone(), merged);
            }
        }
        if !updated.is_empty()
            && let Err(error) = self.app.save_relay_health_observations(label, &updated)
        {
            tracing::debug!(
                target: "marmot_app::relay_health",
                method = "finish_inbox_relay_check",
                error_kind = error.privacy_safe_kind(),
                "failed to persist relay health observations"
            );
        }
    }
}

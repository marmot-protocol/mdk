use super::{MarmotAppRuntime, wait_for_runtime_shutdown};
use crate::{AppError, RelayLiveness, RelayLivenessStatus};
use cgka_traits::MemberId;
use tokio::sync::{Mutex, broadcast, mpsc, watch};
use transport_nostr::canonical_relay;

/// Latest account-scoped relay snapshots. Slow readers may skip intermediate states.
pub struct RuntimeRelayLivenessSubscription {
    pub snapshot: Vec<RelayLiveness>,
    updates: Mutex<mpsc::Receiver<Result<Vec<RelayLiveness>, AppError>>>,
    producer: tokio::task::JoinHandle<()>,
    stopping: watch::Receiver<bool>,
    closed: watch::Sender<bool>,
}

impl RuntimeRelayLivenessSubscription {
    pub async fn recv(&self) -> Result<Option<Vec<RelayLiveness>>, AppError> {
        let mut stopping = self.stopping.clone();
        let mut closed = self.closed.subscribe();
        if *closed.borrow() {
            return Ok(None);
        }
        tokio::select! {
            biased;
            _ = wait_for_runtime_shutdown(&mut stopping) => Ok(None),
            _ = closed.changed() => Ok(None),
            update = async { self.updates.lock().await.recv().await } => update.transpose(),
        }
    }

    /// Stop this observer without disconnecting the account's relays.
    pub fn close(&self) {
        self.closed.send_replace(true);
        self.producer.abort();
    }
}

impl Drop for RuntimeRelayLivenessSubscription {
    fn drop(&mut self) {
        self.producer.abort();
    }
}

impl MarmotAppRuntime {
    /// Configured relay URLs with the account's own pool state; performs no dialing.
    pub async fn account_relay_liveness(
        &self,
        account_ref: &str,
    ) -> Result<Vec<RelayLiveness>, AppError> {
        self.shared.lifecycle().ensure_running()?;
        let account = self.accounts.resolve(account_ref)?;
        let mut rows = self
            .accounts
            .app
            .relay_liveness_config(&account.label)?
            .into_iter()
            .map(|endpoint| RelayLiveness {
                url: endpoint.0,
                status: RelayLivenessStatus::Unknown,
                last_attempt_unix: None,
                last_error: None,
            })
            .collect::<Vec<_>>();
        let account_id = MemberId::new(
            hex::decode(&account.account_id_hex).map_err(|_| AppError::InvalidPublicKey)?,
        );
        if let Some(client) = self
            .shared
            .relay_plane()
            .account_history_relay_client(&account_id)
            .await
        {
            for mut row in client.relay_liveness().await {
                row.url = canonical_relay(&row.url);
                if let Ok(index) = rows.binary_search_by(|current| current.url.cmp(&row.url)) {
                    rows[index] = row;
                }
            }
        }
        Ok(rows)
    }

    /// The account's relay health from its held lists, the relay policy and
    /// the account worker's inbox checks: one row per relay its inbox and
    /// NIP-65 lists name, and warnings about invitations sent through its
    /// published inbox list. Reads only held lists, the relay policy, the
    /// worker's check results and the account's pool state; never dials.
    /// [`super::MarmotAppEvent::RelayHealthChanged`] reports changes other
    /// than liveness, check times and checks in progress.
    pub async fn account_relay_health(
        &self,
        account_ref: &str,
    ) -> Result<crate::AccountRelayHealth, AppError> {
        self.shared.lifecycle().ensure_running()?;
        let account = self.accounts.resolve(account_ref)?;
        let checks = self
            .accounts
            .relay_check_snapshot(&account.account_id_hex)
            .await;
        let mut health = self
            .accounts
            .app
            .account_relay_health(&account.label, &checks)?;
        let liveness = self.account_relay_liveness(&account.label).await?;
        for row in &mut health.rows {
            if let Ok(index) = liveness.binary_search_by(|current| current.url.cmp(&row.url)) {
                row.liveness = liveness[index].status;
            }
        }
        Ok(health)
    }

    /// Check whether the account's allowed inbox and NIP-65 relays are
    /// reachable and serving, and return the account's relay health after it.
    /// The account's worker runs it: each allowed inbox relay (at most 16)
    /// gets one bounded authenticated read of the account's gift wraps (kind
    /// 1059 addressed to it), and each allowed NIP-65-only relay (at most 16)
    /// gets one bounded unauthenticated kind 10002 reachability read, on a
    /// connection of its own within 15 seconds. A remote or host signer may be
    /// asked to sign an inbox relay's authentication challenge, never a NIP-65
    /// probe. A relay the policy refuses is never dialed. One check runs per
    /// account: a call while one runs is refused at once with
    /// [`AppError::RelayCheckRunning`]. Without a running worker the call
    /// fails as the account not being active and dials nothing. A check in
    /// which no relay answered changes nothing. Observations persist in
    /// `app-cache.sqlite3` across restarts. The returned health is the answer;
    /// [`super::MarmotAppEvent::RelayHealthChanged`] follows a changed answer
    /// from the worker.
    pub async fn check_account_relays(
        &self,
        account_ref: &str,
    ) -> Result<crate::AccountRelayHealth, AppError> {
        self.shared.lifecycle().ensure_running()?;
        let account = self.accounts.resolve(account_ref)?;
        self.accounts.check_inbox_relays(&account.label).await?;
        self.account_relay_health(&account.label).await
    }

    /// Dismiss (snooze) the active relay warning matching `(kind,
    /// affected_relays_fingerprint)` for `account_ref`, returning the updated
    /// [`crate::AccountRelayHealth`]. Rejects `Critical` warnings with
    /// [`AppError::RelayWarningNotDismissible`]. Dismissing a warning that is
    /// absent, already dismissed, or whose fingerprint no longer matches (due
    /// to a concurrent relay-set change) is an idempotent no-op returning the
    /// refreshed health without snoozing the replacement warning. Persists in
    /// the account's encrypted `app-cache.sqlite3` with MDK's 14-day snooze
    /// TTL and emits [`super::MarmotAppEvent::RelayHealthChanged`] when the
    /// announced health changes.
    pub async fn dismiss_relay_warning(
        &self,
        account_ref: &str,
        kind: crate::RelayWarningKind,
        affected_relays_fingerprint: &str,
    ) -> Result<crate::AccountRelayHealth, AppError> {
        if kind.is_critical_kind() {
            return Err(AppError::RelayWarningNotDismissible);
        }
        self.shared.lifecycle().ensure_running()?;
        let account = self.accounts.resolve(account_ref)?;
        let checks = self
            .accounts
            .relay_check_snapshot(&account.account_id_hex)
            .await;
        let before = self
            .accounts
            .app
            .account_relay_health(&account.label, &checks)?;
        self.accounts.app.dismiss_relay_warning(
            &account.label,
            kind,
            affected_relays_fingerprint,
            &checks,
        )?;
        let after_base = self
            .accounts
            .app
            .account_relay_health(&account.label, &checks)?;
        let changed = before.announced() != after_base.clone().announced();
        self.notify_relay_health_after_dismissal_change(
            &account.account_id_hex,
            &account.label,
            changed,
        )
        .await;
        self.attach_relay_liveness(&account.label, after_base).await
    }

    /// Clear all dismissed (snoozed) relay warnings for `account_ref`,
    /// returning the updated [`crate::AccountRelayHealth`]. Emits
    /// [`super::MarmotAppEvent::RelayHealthChanged`] when the announced health
    /// changes.
    pub async fn clear_dismissed_relay_warnings(
        &self,
        account_ref: &str,
    ) -> Result<crate::AccountRelayHealth, AppError> {
        self.shared.lifecycle().ensure_running()?;
        let account = self.accounts.resolve(account_ref)?;
        let checks = self
            .accounts
            .relay_check_snapshot(&account.account_id_hex)
            .await;
        let before = self
            .accounts
            .app
            .account_relay_health(&account.label, &checks)?;
        self.accounts
            .app
            .clear_dismissed_relay_warnings(&account.label)?;
        let after_base = self
            .accounts
            .app
            .account_relay_health(&account.label, &checks)?;
        let changed = before.announced() != after_base.clone().announced();
        self.notify_relay_health_after_dismissal_change(
            &account.account_id_hex,
            &account.label,
            changed,
        )
        .await;
        self.attach_relay_liveness(&account.label, after_base).await
    }

    /// Compute a pure local, consent-gated repair proposal for `account_ref`
    /// over cached kind `10050` / `10002` events, dial policy, persisted health
    /// observations, and deployment defaults. Performs zero network I/O and
    /// never signs or publishes events.
    pub async fn propose_relay_repair(
        &self,
        account_ref: &str,
        scope: crate::RelayRepairScope,
    ) -> Result<crate::RelayRepairProposal, AppError> {
        self.shared.lifecycle().ensure_running()?;
        let account = self.accounts.resolve(account_ref)?;
        let checks = self
            .accounts
            .relay_check_snapshot(&account.account_id_hex)
            .await;
        Ok(self
            .accounts
            .app
            .plan_account_relay_repair(&account.label, scope, &checks)?
            .proposal)
    }

    /// Revalidate, sign, publish, and commit a user-confirmed
    /// [`crate::RelayRepairProposal`] for `account_ref`.
    ///
    /// Revalidates locally before signing: if cached relay lists, dial policy,
    /// or persisted health changed since the proposal was computed, returns
    /// [`AppError::StaleRelayRepairProposal`] without signing or publishing.
    /// Confirms only list(s) acknowledged by at least one relay, updates the
    /// local directory cache, refreshes routing, emits
    /// [`super::MarmotAppEvent::RelayHealthChanged`], and returns per-list
    /// publication outcomes alongside updated relay health.
    pub async fn apply_relay_repair(
        &self,
        account_ref: &str,
        proposal: crate::RelayRepairProposal,
    ) -> Result<crate::RelayRepairApplyOutcome, AppError> {
        self.shared.lifecycle().ensure_running()?;
        let account = self.accounts.resolve(account_ref)?;
        let checks = self
            .accounts
            .relay_check_snapshot(&account.account_id_hex)
            .await;
        let before = self
            .accounts
            .app
            .account_relay_health(&account.label, &checks)?;
        let (mut outcome, published) = self
            .accounts
            .app
            .apply_account_relay_repair(&account.label, proposal, &checks)
            .await?;
        let changed = published || before.announced() != outcome.health.clone().announced();
        self.notify_relay_health_after_dismissal_change(
            &account.account_id_hex,
            &account.label,
            changed,
        )
        .await;
        // Enriching with live pool liveness is best-effort once relay
        // publication has already been acknowledged: a concurrent shutdown or
        // transient local read failure must never discard confirmed outcomes.
        match self
            .attach_relay_liveness(&account.label, outcome.health.clone())
            .await
        {
            Ok(enriched) => outcome.health = enriched,
            Err(error) => {
                tracing::warn!(
                    target: "marmot_app::runtime",
                    method = "apply_relay_repair",
                    error_kind = error.privacy_safe_kind(),
                    "failed to attach live relay liveness after confirmed relay repair publication"
                );
            }
        }
        Ok(outcome)
    }

    async fn attach_relay_liveness(
        &self,
        account_label: &str,
        mut health: crate::AccountRelayHealth,
    ) -> Result<crate::AccountRelayHealth, AppError> {
        let liveness = self.account_relay_liveness(account_label).await?;
        for row in &mut health.rows {
            if let Ok(index) = liveness.binary_search_by(|current| current.url.cmp(&row.url)) {
                row.liveness = liveness[index].status;
            }
        }
        Ok(health)
    }

    async fn notify_relay_health_after_dismissal_change(
        &self,
        account_id_hex: &str,
        account_label: &str,
        changed: bool,
    ) {
        if let Ok(Some(lane)) = self.accounts.existing_worker_commands(account_label).await {
            let (respond, response) = tokio::sync::oneshot::channel();
            if lane
                .commands
                .send(super::LifecycleCommand::RefreshRelayHealth { respond }.into())
                .await
                .is_ok()
                && matches!(response.await, Ok(true))
            {
                return;
            }
        }
        // Fallback when no worker is active or the worker could not refresh
        // immediately: emit directly so subscribers re-read. In the rare
        // worker-busy fallback case the worker's next reconciliation may emit
        // one duplicate `RelayHealthChanged`, which is explicitly benign
        // because `account_relay_health` is the source of truth.
        if changed {
            let _ = self
                .accounts
                .events
                .send(super::MarmotAppEvent::RelayHealthChanged {
                    account_id_hex: account_id_hex.to_owned(),
                    account_label: account_label.to_owned(),
                });
        }
    }

    /// Subscribe before reading, so a concurrent transport or list change is retained.
    pub async fn subscribe_relay_liveness(
        &self,
        account_ref: &str,
    ) -> Result<RuntimeRelayLivenessSubscription, AppError> {
        self.shared.lifecycle().ensure_running()?;
        let account = self.accounts.resolve(account_ref)?;
        let mut changes = self.shared.relay_plane().relay_liveness_changes();
        let mut directory_changes = self
            .accounts
            .app
            .inner
            .presentation_signals
            .profile_updates
            .subscribe();
        let stopping = self.shared.lifecycle().subscribe_shutdown();
        let snapshot = self.account_relay_liveness(account_ref).await?;
        let mut current = snapshot.clone();
        let runtime = self.clone();
        let mut producer_stopping = stopping.clone();
        let (tx, rx) = mpsc::channel(1);
        let producer = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = wait_for_runtime_shutdown(&mut producer_stopping) => return,
                    _ = tx.closed() => return,
                    changed = async {
                        match &mut changes {
                            Some(changes) => changes.changed().await,
                            None => std::future::pending().await,
                        }
                    } => {
                        if changed.is_err() { return; }
                    }
                    changed = directory_changes.recv() => {
                        match changed {
                            Ok(account_id) if account_id != account.account_id_hex => continue,
                            Err(broadcast::error::RecvError::Closed) => return,
                            Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                        }
                    }
                }
                let update = runtime.account_relay_liveness(&account.label).await;
                if let Ok(rows) = &update {
                    if *rows == current {
                        continue;
                    }
                    current.clone_from(rows);
                }
                let terminal = update.is_err();
                tokio::select! {
                    biased;
                    _ = wait_for_runtime_shutdown(&mut producer_stopping) => return,
                    result = tx.send(update) => {
                        if result.is_err() || terminal { return; }
                    }
                }
            }
        });
        Ok(RuntimeRelayLivenessSubscription {
            snapshot,
            updates: Mutex::new(rx),
            producer,
            stopping,
            closed: watch::channel(false).0,
        })
    }

    /// Reconnect only a configured relay, never an arbitrary caller-supplied target.
    pub async fn reconnect_relay(
        &self,
        account_ref: &str,
        url: &str,
    ) -> Result<RelayLiveness, AppError> {
        self.shared.lifecycle().ensure_running()?;
        let account = self.accounts.resolve(account_ref)?;
        let canonical = canonical_relay(url);
        let mut row = self
            .accounts
            .reconnect_relay(&account.label, canonical)
            .await?;
        row.url = canonical_relay(&row.url);
        Ok(row)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use futures::{SinkExt, StreamExt};
    use nostr::event::FinalizeEvent;
    use nostr::prelude::{EventBuilder, Keys, Kind, Tag, Timestamp};
    use tokio::net::TcpListener;
    use tokio::sync::Notify;
    use tokio::time::timeout;
    use tokio_tungstenite::accept_async;
    use tokio_tungstenite::tungstenite::Message;
    use transport_nostr_peeler::NostrTransportEvent;

    use crate::{
        AccountRelayListStatus, AppError, MarmotApp, MarmotAppConfig, MarmotAppRuntime,
        MarmotDeployment, RelayRepairMode, RelayRepairScope,
    };

    /// If the runtime enters shutdown while relay publication is in flight so
    /// the post-publish `attach_relay_liveness` call fails with
    /// `RuntimeStopping`, `apply_relay_repair` must still return `Ok(outcome)`
    /// preserving the confirmed publication event ID rather than discarding an
    /// externally committed repair.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn relay_repair_preserves_confirmed_outcome_when_shutdown_fails_post_publish_liveness() {
        let event_seen = Arc::new(Notify::new());
        let allow_ok = Arc::new(Notify::new());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gated_url = format!("ws://{}", listener.local_addr().unwrap());
        let gated_server = tokio::spawn({
            let event_seen = event_seen.clone();
            let allow_ok = allow_ok.clone();
            async move {
                let mut tasks = tokio::task::JoinSet::new();
                while let Ok((stream, _)) = listener.accept().await {
                    let event_seen = event_seen.clone();
                    let allow_ok = allow_ok.clone();
                    tasks.spawn(async move {
                        let Ok(mut socket) = accept_async(stream).await else {
                            return;
                        };
                        while let Some(Ok(message)) = socket.next().await {
                            let Message::Text(text) = message else {
                                continue;
                            };
                            let Ok(frame) = serde_json::from_str::<serde_json::Value>(&text) else {
                                continue;
                            };
                            if frame[0].as_str() == Some("EVENT") {
                                let id = frame[1]["id"].as_str().unwrap_or_default().to_owned();
                                event_seen.notify_one();
                                allow_ok.notified().await;
                                let reply = serde_json::json!(["OK", id, true, ""]);
                                let _ = socket.send(Message::Text(reply.to_string().into())).await;
                            }
                        }
                    });
                }
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let home = marmot_account::AccountHome::open(dir.path());
        let keys = Keys::generate();
        let account = home
            .import_nostr_account(&keys.secret_key().to_secret_hex())
            .unwrap();

        let app = MarmotApp::with_relays_and_config(
            dir.path(),
            vec![gated_url.clone()],
            MarmotAppConfig::default()
                .with_allow_loopback_relay_endpoints(true)
                .with_deployment(MarmotDeployment::neutral()),
        );

        let retired = format!(
            "wss://{}",
            crate::retired_relay_hosts()
                .first()
                .expect("retired relay host")
        );
        let now = crate::unix_now_seconds();
        let nostr_event = EventBuilder::new(Kind::Custom(10_002), "")
            .custom_created_at(Timestamp::from_secs(now.saturating_sub(60)))
            .tags([
                Tag::parse(["r", gated_url.as_str()]).unwrap(),
                Tag::parse(["r", retired.as_str()]).unwrap(),
            ])
            .finalize(&keys)
            .unwrap();
        let nip65_event = NostrTransportEvent::from_nostr_event(&nostr_event).unwrap();
        let mut lists = AccountRelayListStatus::empty();
        lists.nip65 = nostr_directory::relay_list_state_from_event(&nip65_event).unwrap();
        lists.bootstrap_relays = vec![gated_url];
        lists.refresh();
        app.directory()
            .remember_directory_relay_lists(&account.account_id_hex, &lists)
            .unwrap();

        let runtime = MarmotAppRuntime::new(app);
        let proposal = runtime
            .propose_relay_repair(&account.label, RelayRepairScope::Nip65Only)
            .await
            .unwrap();
        assert_eq!(proposal.mode, RelayRepairMode::Applicable);

        let apply_task = tokio::spawn({
            let runtime = runtime.clone();
            let label = account.label.clone();
            async move { runtime.apply_relay_repair(&label, proposal).await }
        });

        // Wait until the relay has received the signed EVENT, then begin
        // shutdown (matching the first step of `runtime.shutdown()`) so the
        // post-publish `attach_relay_liveness` call deterministically fails
        // with `RuntimeStopping` while the in-flight relay ack still arrives.
        timeout(Duration::from_secs(5), event_seen.notified())
            .await
            .expect("relay should receive EVENT");
        assert!(runtime.shared.lifecycle().begin_shutdown());
        assert!(matches!(
            runtime.account_relay_liveness(&account.label).await,
            Err(AppError::RuntimeStopping)
        ));
        allow_ok.notify_one();

        let outcome = apply_task.await.unwrap().expect(
            "confirmed relay publish must not be discarded by post-publish liveness failure",
        );
        assert!(outcome.nip65_published);
        assert!(outcome.nip65_event_id.is_some());
        assert!(outcome.nip65_error.is_none());

        gated_server.abort();
    }
}

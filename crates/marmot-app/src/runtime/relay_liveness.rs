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

    /// Check whether the account's inbox relays serve this account's inbox,
    /// and return the account's relay health after it. The account's worker
    /// runs it: each allowed inbox relay (at most 16) gets one bounded read
    /// of the account's gift wraps (kind 1059 addressed to it) on a
    /// connection of its own, within 15 seconds, answered with the signer
    /// the worker holds: a remote or host signer may be asked to sign the
    /// relay's authentication challenge. A relay the policy refuses is never
    /// dialed. One check runs per account: a call while one runs is refused
    /// at once with [`AppError::RelayCheckRunning`]. Without a running
    /// worker the call fails as the account not being active and dials
    /// nothing. A check in which no relay answered changes nothing. Results
    /// belong to the worker's client and go with it. The returned health is
    /// the answer; [`super::MarmotAppEvent::RelayHealthChanged`] follows a
    /// changed answer from the worker.
    pub async fn check_account_relays(
        &self,
        account_ref: &str,
    ) -> Result<crate::AccountRelayHealth, AppError> {
        self.shared.lifecycle().ensure_running()?;
        let account = self.accounts.resolve(account_ref)?;
        self.accounts.check_inbox_relays(&account.label).await?;
        self.account_relay_health(&account.label).await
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

/// How one candidate relay answered [`MarmotAppRuntime::probe_relays`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayProbeStatus {
    /// The relay finished a bounded read.
    Reachable,
    /// The relay answered but refused the read (authentication, payment,
    /// restriction or rate limit), or its NIP-11 document advertises
    /// publishing limits. It is online; whether it carries group messages
    /// depends on its policy.
    Restricted,
    /// No answer within the budget, or the connection failed.
    Unreachable,
    /// The relay safety policy refuses this address; it was never dialed.
    Refused,
}

/// One candidate relay's probe answer, keyed by the address as given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayProbe {
    pub relay: String,
    pub status: RelayProbeStatus,
    /// Short, untranslated reason for anything but `Reachable`.
    pub detail: Option<String>,
    /// Publishing limits from the relay's NIP-11 document; `None` when the
    /// document is unknown or the relay was never dialed.
    pub write_limits: Option<crate::RelayWriteLimits>,
}

/// Per-relay budget for [`MarmotAppRuntime::probe_relays`].
const RELAY_PROBE_BUDGET: std::time::Duration = std::time::Duration::from_secs(10);

impl MarmotAppRuntime {
    /// Probe candidate relays before a host proposes them, for example as a
    /// group's routing relays (mdk#1369). Each address passes the relay
    /// safety policy first; a refused one is never dialed. Every allowed one
    /// gets one bounded read (10 seconds) of the account's own relay list
    /// and one NIP-11 document fetch, all concurrently, on connections of
    /// their own. A relay that answers but advertises publishing limits is
    /// `Restricted`. Nothing is published and no subscription changes. Results keep the input order; at most
    /// 16 relays per call.
    pub async fn probe_relays(
        &self,
        account_ref: &str,
        relays: Vec<String>,
    ) -> Result<Vec<RelayProbe>, AppError> {
        self.shared.lifecycle().ensure_running()?;
        let account = self.accounts.resolve(account_ref)?;
        if relays.len() > cgka_traits::app_components::NOSTR_ROUTING_MAX_RELAYS {
            return Err(AppError::InvalidNostrRouting(format!(
                "at most {} relays can be probed at once",
                cgka_traits::app_components::NOSTR_ROUTING_MAX_RELAYS
            )));
        }
        let policy = self.accounts.app.inner.config.relay_safety_policy();
        let mut tasks = tokio::task::JoinSet::new();
        let mut results: Vec<Option<RelayProbe>> = vec![None; relays.len()];
        for (index, relay) in relays.into_iter().enumerate() {
            let endpoint = match policy.sanitize_endpoints(
                vec![cgka_traits::TransportEndpoint(relay.clone())],
                "relay probe",
            ) {
                Ok(mut sanitized) if sanitized.len() == 1 => sanitized.remove(0),
                Ok(_) => {
                    results[index] = Some(RelayProbe {
                        relay,
                        status: RelayProbeStatus::Refused,
                        detail: Some("relay probe: invalid relay endpoint".into()),
                        write_limits: None,
                    });
                    continue;
                }
                Err(reason) => {
                    results[index] = Some(RelayProbe {
                        relay,
                        status: RelayProbeStatus::Refused,
                        detail: Some(reason),
                        write_limits: None,
                    });
                    continue;
                }
            };
            let plane = self.shared.relay_plane().clone();
            let query = transport_nostr::DirectoryEventQuery::new(
                10002,
                vec![account.account_id_hex.clone()],
                1,
            );
            let caps = self.accounts.app.inner.relay_caps.clone();
            let caps_policy = policy.clone();
            tasks.spawn(async move {
                let inner_budget = RELAY_PROBE_BUDGET - std::time::Duration::from_millis(100);
                let document_endpoint = endpoint.0.clone();
                let (answer, write_limits) = tokio::join!(
                    tokio::time::timeout(
                        RELAY_PROBE_BUDGET,
                        plane.inspect_directory_events_within(
                            endpoint,
                            query,
                            None,
                            Some(inner_budget),
                        ),
                    ),
                    async {
                        tokio::time::timeout(
                            RELAY_PROBE_BUDGET,
                            caps.write_limits_with_policy(&document_endpoint, &caps_policy),
                        )
                        .await
                        .ok()
                        .flatten()
                    },
                );
                (index, relay, answer, write_limits)
            });
        }
        while let Some(joined) = tasks.join_next().await {
            let Ok((index, relay, answer, write_limits)) = joined else {
                continue;
            };
            results[index] = Some(relay_probe_from_answer(relay, answer, write_limits));
        }
        Ok(results.into_iter().flatten().collect())
    }
}

fn relay_probe_from_answer<T>(
    relay: String,
    answer: Result<
        Result<T, transport_nostr::DirectoryInspectionError>,
        tokio::time::error::Elapsed,
    >,
    write_limits: Option<crate::RelayWriteLimits>,
) -> RelayProbe {
    use transport_nostr::DirectoryInspectionError as E;
    let (status, detail) = match answer {
        Ok(Ok(_)) => (RelayProbeStatus::Reachable, None),
        Err(_) => (RelayProbeStatus::Unreachable, Some("timed out".to_owned())),
        Ok(Err(error)) => {
            let status = match &error {
                E::AuthenticationRequired
                | E::AuthenticationRejected
                | E::PaymentRequired
                | E::RateLimited
                | E::Restricted
                | E::Incomplete => RelayProbeStatus::Restricted,
                _ => RelayProbeStatus::Unreachable,
            };
            (status, Some(format!("{error:?}")))
        }
    };
    let limited = write_limits.is_some_and(crate::RelayWriteLimits::any);
    let (status, detail) = if status == RelayProbeStatus::Reachable && limited {
        (
            RelayProbeStatus::Restricted,
            Some("advertises publishing limits".to_owned()),
        )
    } else {
        (status, detail)
    };
    RelayProbe {
        relay,
        status,
        detail,
        write_limits,
    }
}

#[cfg(test)]
mod relay_probe_tests {
    use super::*;
    use transport_nostr::DirectoryInspectionError as E;

    #[test]
    fn probe_answers_classify_by_what_the_relay_said() {
        let classify =
            |answer| relay_probe_from_answer::<()>("wss://r.example".into(), answer, None).status;
        assert_eq!(classify(Ok(Ok(()))), RelayProbeStatus::Reachable);
        assert_eq!(
            classify(Ok(Err(E::PaymentRequired))),
            RelayProbeStatus::Restricted
        );
        assert_eq!(
            classify(Ok(Err(E::AuthenticationRequired))),
            RelayProbeStatus::Restricted
        );
        assert_eq!(
            classify(Ok(Err(E::Unreachable))),
            RelayProbeStatus::Unreachable
        );
        assert_eq!(
            classify(Ok(Err(E::TimedOut))),
            RelayProbeStatus::Unreachable
        );
    }

    /// A relay that answers the read but advertises publishing limits is
    /// restricted; an open document, or none, leaves it reachable.
    #[test]
    fn advertised_publishing_limits_make_a_reachable_relay_restricted() {
        let probe =
            |limits| relay_probe_from_answer::<()>("wss://r.example".into(), Ok(Ok(())), limits);
        let restricted = crate::RelayWriteLimits {
            restricted_writes: true,
            ..Default::default()
        };
        let limited = probe(Some(restricted));
        assert_eq!(limited.status, RelayProbeStatus::Restricted);
        assert_eq!(limited.write_limits, Some(restricted));
        assert_eq!(
            probe(Some(crate::RelayWriteLimits::default())).status,
            RelayProbeStatus::Reachable
        );
        assert_eq!(probe(None).status, RelayProbeStatus::Reachable);
        // A relay that did not answer stays unreachable whatever its document says.
        assert_eq!(
            relay_probe_from_answer::<()>(
                "wss://r.example".into(),
                Ok(Err(E::Unreachable)),
                Some(restricted)
            )
            .status,
            RelayProbeStatus::Unreachable
        );
    }
}

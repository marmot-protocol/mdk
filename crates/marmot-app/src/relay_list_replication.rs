//! Replication of a generated account's relay lists until relays are seen
//! serving them (mdk#4202).
//!
//! An acknowledgement only says a relay took the event. A relay can still
//! fail the publish, miss a quorum-cancelled follow-up, or acknowledge and
//! then serve nothing, and an inviter that cannot read the kind 10002 and
//! 10050 lists cannot reach the account. So generated setup records, before
//! it sends them, the exact signed lists and every relay that should hold
//! them: the publication route and the relays the NIP-65 list advertises.
//! A relay leaves the record only once a read shows it serving each list
//! (or a newer one this account signed).
//!
//! - **Setup.** Setup stays unfinished, and the account `Publishing`, until
//!   an advertised relay serves both lists ([`MarmotApp::replicate_relay_lists`]
//!   answers [`RelayListAvailability::Served`]). Its retries read back again
//!   rather than trust the acknowledged cache.
//! - **After setup.** The worker's maintenance runs the same pass at
//!   [`MarmotApp::relay_list_replication_due_at`], so a relay that was down
//!   at setup gets the lists when it comes back, across restarts. The
//!   backoff between passes lives in memory: each start reads back once, then
//!   waits up to an hour between passes. Setup owns the record while its
//!   journal exists.
//! - **One pass.** Read the owed kinds back from the relays that still owe
//!   them; resend the original signed event to each relay whose read finished
//!   without it; read those relays again. A relay whose read did not finish
//!   is unknown, not missing, and gets nothing sent.
//! - **Newer lists win.** A list is dropped from the record once this
//!   account authored a newer one (its replaceable-record floor moved past
//!   it) or a read shows a newer one: the older event is never sent again.

use std::collections::BTreeSet;
use std::time::Duration;

use cgka_traits::{MemberId, TransportEndpoint};
use serde::{Deserialize, Serialize};
use transport_nostr::DirectoryEventQuery;
use transport_nostr_adapter::NostrEventPublishRequest;
use transport_nostr_peeler::NostrTransportEvent;

use crate::{AppError, MarmotApp, relay_endpoint_key};

/// How long one read of the relays may take before what it has not heard is
/// unknown.
const READBACK_WAIT: Duration = Duration::from_secs(10);
/// First wait after a pass that left relays owing; doubles per such pass.
const RETRY_BASE_SECS: u64 = 60;
/// Longest wait between passes, so a relay that comes back is repaired
/// within this long.
const RETRY_MAX_SECS: u64 = 60 * 60;

/// Whether the relays the account advertises can serve its relay lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RelayListAvailability {
    /// No replication is owed.
    Untracked,
    /// An advertised relay was seen serving every owed list.
    Served,
    /// No advertised relay was seen serving every owed list yet.
    Unconfirmed,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Replication {
    /// The signed lists, one per kind, exactly as first sent.
    events: Vec<NostrTransportEvent>,
    targets: Vec<Target>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Target {
    endpoint: TransportEndpoint,
    /// The NIP-65 list names this relay, so inviters read it.
    advertised: bool,
    /// Kinds of `events` this relay has not been seen serving.
    owed: BTreeSet<u64>,
}

impl Replication {
    fn event(&self, kind: u64) -> Option<&NostrTransportEvent> {
        self.events.iter().find(|event| event.kind == kind)
    }

    fn owing(&self) -> Vec<TransportEndpoint> {
        self.targets
            .iter()
            .filter(|target| !target.owed.is_empty())
            .map(|target| target.endpoint.clone())
            .collect()
    }

    fn availability(&self) -> RelayListAvailability {
        if self
            .targets
            .iter()
            .any(|target| target.advertised && target.owed.is_empty())
        {
            RelayListAvailability::Served
        } else {
            RelayListAvailability::Unconfirmed
        }
    }

    fn drop_kind(&mut self, kind: u64) {
        self.events.retain(|event| event.kind != kind);
        for target in &mut self.targets {
            target.owed.remove(&kind);
        }
    }

    /// Clear what `records` show each relay serving: the exact event, or a
    /// newer one of this account's, which also ends the older one's
    /// replication everywhere.
    fn observe(&mut self, records: &[transport_nostr::DirectoryRelayEventRecord]) {
        for record in records {
            let Some(ours) = self.event(record.event.kind) else {
                continue;
            };
            if record.event.pubkey != ours.pubkey {
                continue;
            }
            let kind = ours.kind;
            if record.event.created_at > ours.created_at {
                self.drop_kind(kind);
                continue;
            }
            if record.event.id != ours.id {
                continue;
            }
            let served = record
                .endpoints
                .iter()
                .map(relay_endpoint_key)
                .collect::<BTreeSet<_>>();
            for target in &mut self.targets {
                if served.contains(&relay_endpoint_key(&target.endpoint)) {
                    target.owed.remove(&kind);
                }
            }
        }
    }

    /// One exact-event resend per (relay, kind) whose finished read did not
    /// return it.
    fn resends(&self, finished: &[TransportEndpoint]) -> Vec<NostrEventPublishRequest> {
        let finished = finished
            .iter()
            .map(relay_endpoint_key)
            .collect::<BTreeSet<_>>();
        let mut requests = Vec::new();
        for target in &self.targets {
            if !finished.contains(&relay_endpoint_key(&target.endpoint)) {
                continue;
            }
            for kind in &target.owed {
                if let Some(event) = self.event(*kind) {
                    requests.push(NostrEventPublishRequest {
                        endpoints: vec![target.endpoint.clone()],
                        event: event.clone(),
                        required_acks: 1,
                    });
                }
            }
        }
        requests
    }

    fn queries(&self) -> Vec<DirectoryEventQuery> {
        self.events
            .iter()
            // Room past the one current list so a read that returns it is
            // not cut short.
            .map(|event| DirectoryEventQuery::new(event.kind, vec![event.pubkey.clone()], 4))
            .collect()
    }
}

impl crate::AppClient {
    /// Maintenance's relay-list replication pass, when one is due. A failed
    /// pass leaves the record for the next.
    pub(crate) async fn drive_relay_list_replication(&mut self) {
        if self.runtime.maintenance_is_paused() {
            return;
        }
        let label = self.state.label.clone();
        let due = self
            .app
            .relay_list_replication_due_at(&label)
            .ok()
            .flatten()
            .is_some_and(|at| at <= crate::unix_now_seconds());
        if !due {
            return;
        }
        if let Err(error) = self.app.replicate_relay_lists(&label).await {
            tracing::warn!(
                target: "marmot_app",
                method = "drive_relay_list_replication",
                error_kind = error.privacy_safe_kind(),
                "relay-list replication pass failed; retrying at a later maintenance pass"
            );
        }
    }
}

impl MarmotApp {
    /// Record that `events`, already signed and about to be sent, are owed to
    /// every relay in `route` and in `advertised`. Replaces any earlier
    /// record: these lists supersede the ones it held.
    pub(crate) fn begin_relay_list_replication(
        &self,
        label: &str,
        events: Vec<NostrTransportEvent>,
        route: &[TransportEndpoint],
        advertised: &[TransportEndpoint],
    ) -> Result<(), AppError> {
        let advertised_keys = advertised
            .iter()
            .map(relay_endpoint_key)
            .collect::<BTreeSet<_>>();
        let kinds = events
            .iter()
            .map(|event| event.kind)
            .collect::<BTreeSet<_>>();
        let mut seen = BTreeSet::new();
        let targets = route
            .iter()
            .chain(advertised)
            .filter(|endpoint| seen.insert(relay_endpoint_key(endpoint)))
            .map(|endpoint| Target {
                endpoint: endpoint.clone(),
                advertised: advertised_keys.contains(&relay_endpoint_key(endpoint)),
                owed: kinds.clone(),
            })
            .collect();
        self.store_relay_list_replication(label, Some(&Replication { events, targets }))?;
        self.relay_list_replication_backoff().remove(label);
        Ok(())
    }

    fn relay_list_replication_backoff(
        &self,
    ) -> std::sync::MutexGuard<'_, std::collections::HashMap<String, (u32, u64)>> {
        self.inner
            .relay_list_replication_backoff
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// When maintenance should next run [`Self::replicate_relay_lists`], in
    /// unix seconds; `None` while nothing is owed or setup still owns it.
    pub(crate) fn relay_list_replication_due_at(
        &self,
        label: &str,
    ) -> Result<Option<u64>, AppError> {
        if self.account_home().account_setup_state(label)?.is_some() {
            return Ok(None);
        }
        if self.account_home().relay_list_replication(label)?.is_none() {
            return Ok(None);
        }
        Ok(Some(
            self.relay_list_replication_backoff()
                .get(label)
                .map_or(0, |(_, next_attempt_at)| *next_attempt_at),
        ))
    }

    /// One bounded pass of reading back, resending and reading back again
    /// (module docs). Owed work stays recorded for the next pass; a pass that
    /// fails or leaves relays owing pushes the next one back.
    pub(crate) async fn replicate_relay_lists(
        &self,
        label: &str,
    ) -> Result<RelayListAvailability, AppError> {
        let pass = self.replicate_relay_lists_once(label).await;
        if pass.is_err() {
            self.back_off_relay_list_replication(label);
        }
        pass
    }

    fn back_off_relay_list_replication(&self, label: &str) {
        let mut backoff = self.relay_list_replication_backoff();
        let (failed_passes, next_attempt_at) = backoff.entry(label.to_owned()).or_default();
        *failed_passes = failed_passes.saturating_add(1);
        let wait = RETRY_BASE_SECS
            .saturating_mul(1_u64 << failed_passes.saturating_sub(1).min(16))
            .min(RETRY_MAX_SECS);
        *next_attempt_at = crate::unix_now_seconds().saturating_add(wait);
    }

    async fn replicate_relay_lists_once(
        &self,
        label: &str,
    ) -> Result<RelayListAvailability, AppError> {
        let Some(mut replication) = self.load_relay_list_replication(label)? else {
            return Ok(RelayListAvailability::Untracked);
        };
        let account = self.account_home().account(label)?;
        let floors = self.account_home().replaceable_record_floors(label)?;
        for kind in replication
            .events
            .iter()
            .filter(|event| {
                floors
                    .get(&event.kind)
                    .is_some_and(|f| *f > event.created_at)
            })
            .map(|event| event.kind)
            .collect::<Vec<_>>()
        {
            replication.drop_kind(kind);
        }
        let owing = replication.owing();
        if !owing.is_empty() && !replication.events.is_empty() {
            let finished = self.read_back_relay_lists(&mut replication, owing).await;
            let resends = replication.resends(&finished);
            if !resends.is_empty() {
                let resent = resends
                    .iter()
                    .flat_map(|request| request.endpoints.clone())
                    .collect::<Vec<_>>();
                match self.resend_relay_lists(&account, &resends).await {
                    // An acknowledgement is not availability: read again.
                    Ok(()) => {
                        self.read_back_relay_lists(&mut replication, resent).await;
                    }
                    // Still owed; the backoff below spaces the next try.
                    Err(error) => tracing::warn!(
                        target: "marmot_app",
                        method = "replicate_relay_lists",
                        error_kind = error.privacy_safe_kind(),
                        "could not resend relay lists"
                    ),
                }
            }
        }
        let availability = replication.availability();
        if replication.events.is_empty() || replication.owing().is_empty() {
            // Setup's retries tell an acknowledged bootstrap from one sent
            // before this record existed by the record, so keep it until
            // setup finishes; maintenance removes it after.
            let setup_open = self.account_home().account_setup_state(label)?.is_some();
            self.store_relay_list_replication(label, setup_open.then_some(&replication))?;
            self.relay_list_replication_backoff().remove(label);
            return Ok(if replication.events.is_empty() {
                RelayListAvailability::Untracked
            } else {
                RelayListAvailability::Served
            });
        }
        self.back_off_relay_list_replication(label);
        tracing::debug!(
            target: "marmot_app",
            method = "replicate_relay_lists",
            owing = replication.owing().len(),
            served = availability == RelayListAvailability::Served,
            "relay lists still owed to some relays"
        );
        self.store_relay_list_replication(label, Some(&replication))?;
        Ok(availability)
    }

    async fn resend_relay_lists(
        &self,
        account: &marmot_account::AccountSummary,
        resends: &[NostrEventPublishRequest],
    ) -> Result<(), AppError> {
        let signer = self.account_signer_for_summary(account)?;
        let relay_client =
            self.relay_client_for_account_id(&account.account_id_hex, signer.as_nostr_signer());
        let account_id = MemberId::new(hex::decode(&account.account_id_hex)?);
        let outcomes = relay_client
            .publish_events_for_account(&account_id, resends)
            .await;
        tracing::debug!(
            target: "marmot_app",
            method = "resend_relay_lists",
            resent = resends.len(),
            accepted = outcomes
                .iter()
                .filter(|outcome| outcome.as_ref().is_ok_and(|o| !o.accepted.is_empty()))
                .count(),
            "resent relay lists to relays that did not serve them"
        );
        Ok(())
    }

    /// Read the owed kinds from `endpoints` and clear what they serve.
    /// Returns the relays whose read finished; an error or timeout finishes
    /// none.
    async fn read_back_relay_lists(
        &self,
        replication: &mut Replication,
        endpoints: Vec<TransportEndpoint>,
    ) -> Vec<TransportEndpoint> {
        let read = tokio::time::timeout(
            READBACK_WAIT,
            self.inner
                .relay_plane
                .fetch_directory_events_with_completion(endpoints, replication.queries()),
        )
        .await;
        match read {
            Ok(Ok(outcome)) => {
                replication.observe(&outcome.records);
                outcome.complete_endpoints
            }
            Ok(Err(_)) | Err(_) => {
                tracing::debug!(
                    target: "marmot_app",
                    method = "read_back_relay_lists",
                    timed_out = read.is_err(),
                    "relay-list readback did not finish"
                );
                Vec::new()
            }
        }
    }

    fn load_relay_list_replication(&self, label: &str) -> Result<Option<Replication>, AppError> {
        let Some(bytes) = self.account_home().relay_list_replication(label)? else {
            return Ok(None);
        };
        match serde_json::from_slice(&bytes) {
            Ok(replication) => Ok(Some(replication)),
            // Unreadable owed work cannot be done; drop it rather than fail
            // every pass. Setup then republishes as for a lost record.
            Err(_) => {
                tracing::warn!(
                    target: "marmot_app",
                    method = "load_relay_list_replication",
                    "dropping unreadable relay-list replication record"
                );
                self.store_relay_list_replication(label, None)?;
                Ok(None)
            }
        }
    }

    fn store_relay_list_replication(
        &self,
        label: &str,
        replication: Option<&Replication>,
    ) -> Result<(), AppError> {
        let bytes = replication.map(serde_json::to_vec).transpose()?;
        Ok(self
            .account_home()
            .set_relay_list_replication(label, bytes.as_deref())?)
    }
}

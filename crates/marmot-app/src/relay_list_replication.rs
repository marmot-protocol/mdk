//! Replication of a generated account's relay lists until relays are seen
//! serving them (mdk#4202).
//!
//! An acknowledgement only says a relay took the event. A relay can still
//! fail the publish, miss a quorum-cancelled follow-up, or acknowledge and
//! then serve nothing, and an inviter that cannot read the kind 10002 and
//! 10050 lists cannot reach the account. So generated setup records, before
//! it sends them, the exact signed lists and every relay that should hold
//! them: the publication route and the relays the NIP-65 list advertises.
//! A relay leaves the record only once a read shows it serving each list.
//!
//! - **Setup.** Setup stays unfinished, and the account `Publishing`, until
//!   a relay the current NIP-65 list advertises serves both current lists
//!   ([`MarmotApp::replicate_relay_lists`] answers
//!   [`RelayListAvailability::Served`]). Its retries read back the recorded
//!   lists rather than trust the acknowledged cache; a confirmed setup whose
//!   record is missing rebuilds it from what the relays serve.
//! - **After setup.** The worker's maintenance runs the same pass at
//!   [`MarmotApp::relay_list_replication_due_at`], so a relay that was down
//!   at setup gets the lists when it comes back, across restarts. The
//!   backoff between passes lives in memory: each start reads back once, then
//!   waits up to an hour between passes (setup starts at seconds, not a
//!   minute, and is not limited to a number of attempts). Setup owns the
//!   record while its journal exists.
//! - **One pass.** Read the owed kinds back from the relays that still owe
//!   them; resend the recorded signed event to each relay whose read finished
//!   without it; read those relays again. A relay whose read did not finish
//!   is unknown, not missing, and gets nothing sent.
//! - **Newer lists win.** A newer list this account signed, found by a read
//!   or signed here, replaces the recorded one: every relay owes it instead,
//!   and a newer NIP-65 list decides which relays count as advertised. A
//!   recorded list behind this account's timestamp floor, with the newer one
//!   not in hand, is never sent again: setup waits until a read finds the
//!   newer one, and maintenance leaves it to the publication that made it.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use cgka_traits::{MemberId, TransportEndpoint};
use serde::{Deserialize, Serialize};
use transport_nostr::{DirectoryEventQuery, DirectoryRelayEventRecord};
use transport_nostr_adapter::{
    KIND_MARMOT_INBOX_RELAY_LIST, KIND_NIP65_RELAY_LIST, NostrEventPublishRequest,
};
use transport_nostr_peeler::NostrTransportEvent;

use crate::key_package_records::publish_endpoints_from_bootstrap;
use crate::{
    AccountRelayListBootstrap, AccountRelayListStatus, AppError, MarmotApp, relay_endpoint_key,
};

/// How long one read of the relays may take before what it has not heard is
/// unknown.
const READBACK_WAIT: Duration = Duration::from_secs(10);
/// First wait after a pass that left relays owing; doubles per such pass.
/// Setup, which the user waits on, retries sooner.
const RETRY_BASE_SECS: u64 = 60;
const SETUP_RETRY_BASE_SECS: u64 = 1;
/// Longest wait between passes, so a relay that comes back is repaired
/// within this long.
const RETRY_MAX_SECS: u64 = 60 * 60;
const LIST_KINDS: [u64; 2] = [KIND_NIP65_RELAY_LIST, KIND_MARMOT_INBOX_RELAY_LIST];

/// Whether the relays the account advertises can serve its relay lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RelayListAvailability {
    /// No replication is recorded.
    Untracked,
    /// An advertised relay was seen serving every current list.
    Served,
    /// No advertised relay was seen serving every current list yet.
    Unconfirmed,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Replication {
    /// The newest signed lists known, one per kind.
    events: Vec<NostrTransportEvent>,
    targets: Vec<Target>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Target {
    endpoint: TransportEndpoint,
    /// The current NIP-65 list names this relay, so inviters read it.
    advertised: bool,
    /// Kinds of `events` this relay has not been seen serving.
    owed: BTreeSet<u64>,
}

impl Replication {
    fn new(
        events: Vec<NostrTransportEvent>,
        route: &[TransportEndpoint],
        advertised: &[TransportEndpoint],
    ) -> Self {
        let mut replication = Self {
            events: Vec::new(),
            targets: Vec::new(),
        };
        for endpoint in route {
            replication.target(endpoint);
        }
        for endpoint in advertised {
            replication.target(endpoint).advertised = true;
        }
        for event in events {
            replication.adopt(event);
        }
        replication
    }

    /// The target for `endpoint`, added owing every recorded kind.
    fn target(&mut self, endpoint: &TransportEndpoint) -> &mut Target {
        let key = relay_endpoint_key(endpoint);
        let index = match self
            .targets
            .iter()
            .position(|target| relay_endpoint_key(&target.endpoint) == key)
        {
            Some(index) => index,
            None => {
                self.targets.push(Target {
                    endpoint: endpoint.clone(),
                    advertised: false,
                    owed: self.events.iter().map(|event| event.kind).collect(),
                });
                self.targets.len() - 1
            }
        };
        &mut self.targets[index]
    }

    fn event(&self, kind: u64) -> Option<&NostrTransportEvent> {
        self.events.iter().find(|event| event.kind == kind)
    }

    /// Record `event` when it is newer than the recorded list of its kind:
    /// every relay owes it now, and a NIP-65 list names the advertised relays.
    fn adopt(&mut self, event: NostrTransportEvent) {
        if self
            .event(event.kind)
            .is_some_and(|current| current.created_at >= event.created_at)
        {
            return;
        }
        let kind = event.kind;
        if kind == KIND_NIP65_RELAY_LIST {
            let advertised = nostr_directory::relay_list_state_from_event(&event)
                .map(|state| state.write_relays)
                .unwrap_or_default();
            for target in &mut self.targets {
                target.advertised = false;
            }
            for relay in advertised {
                self.target(&TransportEndpoint(relay)).advertised = true;
            }
        }
        self.events.retain(|current| current.kind != kind);
        self.events.push(event);
        for target in &mut self.targets {
            target.owed.insert(kind);
        }
    }

    fn drop_kind(&mut self, kind: u64) {
        self.events.retain(|event| event.kind != kind);
        for target in &mut self.targets {
            target.owed.remove(&kind);
        }
    }

    fn owing(&self) -> Vec<TransportEndpoint> {
        self.targets
            .iter()
            .filter(|target| !target.owed.is_empty())
            .map(|target| target.endpoint.clone())
            .collect()
    }

    /// Kinds recorded behind `floors`: this account signed a newer list that
    /// is not in hand.
    fn stale(&self, floors: &BTreeMap<u64, u64>) -> BTreeSet<u64> {
        self.events
            .iter()
            .filter(|event| {
                floors
                    .get(&event.kind)
                    .is_some_and(|floor| *floor > event.created_at)
            })
            .map(|event| event.kind)
            .collect()
    }

    fn availability(&self, stale: &BTreeSet<u64>) -> RelayListAvailability {
        if stale.is_empty()
            && LIST_KINDS.iter().all(|kind| self.event(*kind).is_some())
            && self
                .targets
                .iter()
                .any(|target| target.advertised && target.owed.is_empty())
        {
            RelayListAvailability::Served
        } else {
            RelayListAvailability::Unconfirmed
        }
    }

    /// Adopt the newest list of each kind `records` carry, then clear each
    /// relay that serves a recorded list.
    fn observe(&mut self, account_id_hex: &str, records: &[DirectoryRelayEventRecord]) {
        let own = |record: &&DirectoryRelayEventRecord| {
            record.event.pubkey == account_id_hex && LIST_KINDS.contains(&record.event.kind)
        };
        for record in records.iter().filter(own) {
            self.adopt(record.event.clone());
        }
        for record in records.iter().filter(own) {
            if self
                .event(record.event.kind)
                .is_none_or(|current| current.id != record.event.id)
            {
                continue;
            }
            let served = record
                .endpoints
                .iter()
                .map(relay_endpoint_key)
                .collect::<BTreeSet<_>>();
            for target in &mut self.targets {
                if served.contains(&relay_endpoint_key(&target.endpoint)) {
                    target.owed.remove(&record.event.kind);
                }
            }
        }
    }

    /// One recorded-event resend per (relay, kind) whose finished read did
    /// not return it, leaving `stale` kinds unsent.
    fn resends(
        &self,
        finished: &[TransportEndpoint],
        stale: &BTreeSet<u64>,
    ) -> Vec<NostrEventPublishRequest> {
        let finished = finished
            .iter()
            .map(relay_endpoint_key)
            .collect::<BTreeSet<_>>();
        let mut requests = Vec::new();
        for target in &self.targets {
            if !finished.contains(&relay_endpoint_key(&target.endpoint)) {
                continue;
            }
            for kind in target.owed.difference(stale) {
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
}

/// Both list kinds of `account_id_hex`, with room past the one current list
/// so a read that returns it is not cut short.
fn list_queries(account_id_hex: &str) -> Vec<DirectoryEventQuery> {
    LIST_KINDS
        .iter()
        .map(|kind| DirectoryEventQuery::new(*kind, vec![account_id_hex.to_owned()], 4))
        .collect()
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
        self.store_relay_list_replication(
            label,
            Some(&Replication::new(events, route, advertised)),
        )?;
        self.relay_list_replication_backoff().remove(label);
        Ok(())
    }

    /// Have a recorded replication follow `event` when it is a relay list
    /// this account just signed: every newer list is the one owed. Nothing is
    /// recorded when no replication is.
    pub(crate) fn adopt_relay_list_replication_event(
        &self,
        label: &str,
        event: &NostrTransportEvent,
    ) -> Result<(), AppError> {
        if !LIST_KINDS.contains(&event.kind) {
            return Ok(());
        }
        let Some(mut replication) = self.load_relay_list_replication(label)? else {
            return Ok(());
        };
        replication.adopt(event.clone());
        self.store_relay_list_replication(label, Some(&replication))
    }

    /// Whether a readable replication record exists; an unreadable one is
    /// removed, so setup rebuilds it.
    pub(crate) fn relay_list_replication_recorded(&self, label: &str) -> Result<bool, AppError> {
        Ok(self.load_relay_list_replication(label)?.is_some())
    }

    /// Rebuild the record of a confirmed generated setup that has none (one
    /// from before mdk#4202, or unreadable): record the newest lists the
    /// route and advertised relays serve. A kind none of them serves is
    /// signed afresh from the cached `status`, unless a list found is newer
    /// than the cache. Fails, for setup to retry, when no read finished or the
    /// cache is behind.
    pub(crate) async fn rebuild_relay_list_replication(
        &self,
        label: &str,
        bootstrap: &AccountRelayListBootstrap,
        status: &AccountRelayListStatus,
    ) -> Result<(), AppError> {
        let account = self.account_home().account(label)?;
        let route = self.publish_route_including_requested(
            &account.account_id_hex,
            publish_endpoints_from_bootstrap(bootstrap),
        );
        let mut replication = Replication::new(Vec::new(), &route, &bootstrap.default_relays);
        let read = tokio::time::timeout(
            READBACK_WAIT,
            self.inner
                .relay_plane
                .fetch_directory_events_with_completion(
                    replication
                        .targets
                        .iter()
                        .map(|target| target.endpoint.clone())
                        .collect(),
                    list_queries(&account.account_id_hex),
                ),
        )
        .await;
        let Ok(Ok(outcome)) = read else {
            self.back_off_relay_list_replication(label);
            return Err(AppError::Publish(
                "could not read the account's relay lists to resume setup".into(),
            ));
        };
        replication.observe(&account.account_id_hex, &outcome.records);
        if LIST_KINDS
            .iter()
            .any(|kind| replication.event(*kind).is_none())
        {
            let cached_behind = replication.events.iter().any(|event| {
                let cached = if event.kind == KIND_NIP65_RELAY_LIST {
                    &status.nip65
                } else {
                    &status.inbox
                };
                event.created_at > cached.created_at
            });
            if outcome.complete_endpoints.is_empty() || cached_behind {
                self.back_off_relay_list_replication(label);
                return Err(AppError::Publish(
                    "could not establish the account's current relay lists to resume setup".into(),
                ));
            }
            for event in self.sign_relay_lists_from_status(label, status).await? {
                replication.adopt(event);
            }
        }
        self.store_relay_list_replication(label, Some(&replication))?;
        self.relay_list_replication_backoff().remove(label);
        Ok(())
    }

    /// When a setup whose last pass left the relay lists unserved should read
    /// them back again, in unix seconds.
    pub(crate) fn relay_list_replication_retry_at(&self, label: &str) -> Option<u64> {
        self.relay_list_replication_backoff()
            .get(label)
            .map(|(_, next_attempt_at)| *next_attempt_at)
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
        let base = match self.account_home().account_setup_state(label) {
            Ok(Some(_)) => SETUP_RETRY_BASE_SECS,
            _ => RETRY_BASE_SECS,
        };
        let mut backoff = self.relay_list_replication_backoff();
        let (failed_passes, next_attempt_at) = backoff.entry(label.to_owned()).or_default();
        *failed_passes = failed_passes.saturating_add(1);
        let wait = base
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
        let setup_open = self.account_home().account_setup_state(label)?.is_some();
        let floors = self.account_home().replaceable_record_floors(label)?;
        let owing = replication.owing();
        if !owing.is_empty() {
            let finished = self
                .read_back_relay_lists(&account.account_id_hex, &mut replication, owing)
                .await;
            let resends = replication.resends(&finished, &replication.stale(&floors));
            if !resends.is_empty() {
                let resent = resends
                    .iter()
                    .flat_map(|request| request.endpoints.clone())
                    .collect::<Vec<_>>();
                match self.resend_relay_lists(&account, &resends).await {
                    // An acknowledgement is not availability: read again.
                    Ok(()) => {
                        self.read_back_relay_lists(
                            &account.account_id_hex,
                            &mut replication,
                            resent,
                        )
                        .await;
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
        // A list signed during this pass is recorded in the file; keep it.
        let Some(current) = self.load_relay_list_replication(label)? else {
            return Ok(RelayListAvailability::Untracked);
        };
        for event in current.events {
            replication.adopt(event);
        }
        let floors = self.account_home().replaceable_record_floors(label)?;
        let stale = replication.stale(&floors);
        if !setup_open {
            // After setup, the publication that signed the newer list owns it.
            for kind in &stale {
                replication.drop_kind(*kind);
            }
        }
        let availability = replication.availability(&stale);
        if replication.events.is_empty()
            || (replication.owing().is_empty() && (stale.is_empty() || !setup_open))
        {
            // Setup's retries tell an acknowledged bootstrap from one sent
            // before this record existed by the record, so keep it until
            // setup finishes; maintenance removes it after.
            self.store_relay_list_replication(label, setup_open.then_some(&replication))?;
            self.relay_list_replication_backoff().remove(label);
            return Ok(availability);
        }
        self.back_off_relay_list_replication(label);
        tracing::debug!(
            target: "marmot_app",
            method = "replicate_relay_lists",
            owing = replication.owing().len(),
            stale = stale.len(),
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

    /// Read both lists from `endpoints`, adopt newer ones and clear what they
    /// serve. Returns the relays whose read finished; an error or timeout
    /// finishes none.
    async fn read_back_relay_lists(
        &self,
        account_id_hex: &str,
        replication: &mut Replication,
        endpoints: Vec<TransportEndpoint>,
    ) -> Vec<TransportEndpoint> {
        let read = tokio::time::timeout(
            READBACK_WAIT,
            self.inner
                .relay_plane
                .fetch_directory_events_with_completion(endpoints, list_queries(account_id_hex)),
        )
        .await;
        match read {
            Ok(Ok(outcome)) => {
                replication.observe(account_id_hex, &outcome.records);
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
            // every pass. Setup then rebuilds it.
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

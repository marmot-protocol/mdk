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
//! - **The record holds the account's current signed lists.** Every relay
//!   list this account signs passes through
//!   [`MarmotApp::adopt_relay_list_replication_event`] before anything sends
//!   it, and a newer list a read finds is adopted the same way: every relay
//!   owes the newer list instead, and a newer NIP-65 list decides which
//!   relays count as advertised. Newer means a later `created_at`, or the
//!   lower id at the same one, as relays decide. A recorded list from beyond
//!   the directory's future limit also gives way to one this account signs
//!   later with the same or an earlier date. It gets such a date only once
//!   relays refused the recorded one. Resent, that would undo the new list as
//!   soon as relays accept its date. Nothing here signs a list.
//!   Resending an exact signed list is always safe: a relay holding a newer
//!   one keeps it.
//! - **One lock.** Every read-modify-write of the record and its backoff
//!   holds `MarmotAppInner::relay_list_replication`, and network work runs
//!   outside it: a pass applies what a read observed to the record as it is
//!   then, so a list adopted meanwhile is never lost.
//! - **Setup.** Setup stays unfinished, and the account `Publishing`, until
//!   a relay the current NIP-65 list advertises serves both current lists
//!   ([`MarmotApp::replicate_relay_lists`] answers
//!   [`RelayListAvailability::Served`]). It waits on this pass's backoff, from
//!   one second doubling to an hour, without an attempt limit.
//! - **No record, no check.** A confirmed setup without a readable record
//!   (one from before mdk#4202, or a damaged file) has no signed lists to
//!   verify or resend, so it finishes on its acknowledgements as before.
//! - **After setup.** The worker's maintenance runs the same pass at
//!   [`MarmotApp::relay_list_replication_due_at`], so a relay that was down
//!   at setup gets the lists when it comes back, across restarts. The
//!   backoff lives in memory: each start reads back once, then waits from a
//!   minute up to an hour between passes. Setup owns the record while its
//!   journal exists.
//! - **One pass.** Read the owed kinds back from the relays that still owe
//!   them, at most [`READ_BATCH`] relays per request; resend the recorded
//!   signed event to each relay whose read finished without it; read those
//!   relays again. A relay whose read did not finish is unknown, not
//!   missing, and gets nothing sent.

use std::collections::{BTreeSet, HashMap};
use std::sync::MutexGuard;
use std::time::Duration;

use cgka_traits::{MemberId, TransportEndpoint};
use serde::{Deserialize, Serialize};
use transport_nostr::{DirectoryEventQuery, DirectoryRelayEventRecord, canonical_relay};
use transport_nostr_adapter::{
    KIND_MARMOT_INBOX_RELAY_LIST, KIND_NIP65_RELAY_LIST, NostrEventPublishRequest,
};
use transport_nostr_peeler::NostrTransportEvent;

use crate::{AppError, MarmotApp};

/// How long one read of the relays may take before what it has not heard is
/// unknown.
const READBACK_WAIT: Duration = Duration::from_secs(10);
/// Relays per read: the relay plane refuses a route longer than this
/// (`transport_nostr` relay safety policy).
const READ_BATCH: usize = 16;
/// First wait after a pass that left relays owing; doubles per such pass.
const RETRY_BASE_SECS: u64 = 60;
/// Setup, which the user waits on, retries sooner.
const SETUP_RETRY_BASE_SECS: u64 = 1;
/// Longest wait between passes, so a relay that comes back is repaired
/// within this long.
const RETRY_MAX_SECS: u64 = 60 * 60;
const LIST_KINDS: [u64; 2] = [KIND_NIP65_RELAY_LIST, KIND_MARMOT_INBOX_RELAY_LIST];

/// In-memory replication state, under the lock every record change holds.
#[derive(Debug, Default)]
pub(crate) struct RelayListReplicationState {
    /// Per account label: passes in a row that left the lists owed, and the
    /// unix second before which the next pass should not run.
    backoff: HashMap<String, (u32, u64)>,
}

/// Whether the relays the account advertises can serve its relay lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RelayListAvailability {
    /// No replication is recorded.
    Untracked,
    /// An advertised relay was seen serving both current lists.
    Served,
    /// No advertised relay was seen serving both current lists yet.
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

/// What one read of the relays showed.
#[derive(Default)]
struct Readback {
    records: Vec<DirectoryRelayEventRecord>,
    /// Relays whose read finished; what they did not return they lack.
    finished: Vec<TransportEndpoint>,
}

impl Replication {
    fn new(route: &[TransportEndpoint], advertised: &[TransportEndpoint]) -> Self {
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
        replication
    }

    /// The target for `endpoint`, added owing every recorded kind.
    fn target(&mut self, endpoint: &TransportEndpoint) -> &mut Target {
        let key = canonical_relay(endpoint.as_str());
        let index = match self
            .targets
            .iter()
            .position(|target| canonical_relay(target.endpoint.as_str()) == key)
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

    /// Record `event` when relays would keep it over the recorded list of
    /// its kind: every relay owes it now, and a NIP-65 list names the
    /// advertised relays.
    fn adopt(&mut self, event: NostrTransportEvent) {
        if self
            .event(event.kind)
            .is_some_and(|current| current.version() >= event.version())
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

    fn owing(&self) -> impl Iterator<Item = &TransportEndpoint> {
        self.targets
            .iter()
            .filter(|target| !target.owed.is_empty())
            .map(|target| &target.endpoint)
    }

    fn has_both_lists(&self) -> bool {
        LIST_KINDS.iter().all(|kind| self.event(*kind).is_some())
    }

    fn availability(&self) -> RelayListAvailability {
        if self.has_both_lists()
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
                .map(|endpoint| canonical_relay(endpoint.as_str()))
                .collect::<BTreeSet<_>>();
            for target in &mut self.targets {
                if served.contains(&canonical_relay(target.endpoint.as_str())) {
                    target.owed.remove(&record.event.kind);
                }
            }
        }
    }

    /// One recorded-event resend per (relay, kind) whose finished read did
    /// not return it.
    fn resends(&self, finished: &[TransportEndpoint]) -> Vec<NostrEventPublishRequest> {
        let finished = finished
            .iter()
            .map(|endpoint| canonical_relay(endpoint.as_str()))
            .collect::<BTreeSet<_>>();
        let mut requests = Vec::new();
        for target in &self.targets {
            if !finished.contains(&canonical_relay(target.endpoint.as_str())) {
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
    fn relay_list_replication_state(&self) -> MutexGuard<'_, RelayListReplicationState> {
        self.inner
            .relay_list_replication
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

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
        let mut replication = Replication::new(route, advertised);
        for event in events {
            replication.adopt(event);
        }
        let mut state = self.relay_list_replication_state();
        self.store_relay_list_replication(label, Some(&replication))?;
        state.backoff.remove(label);
        drop(state);
        if let Ok(account) = self.account_home().account(label) {
            self.inner
                .device_group_wakes
                .maintenance_state_changed(&account.account_id_hex);
        }
        Ok(())
    }

    /// Have a recorded replication follow `event` when it is a relay list
    /// this account just signed, before anything sends it. Nothing is
    /// recorded when no replication is.
    pub(crate) fn adopt_relay_list_replication_event(
        &self,
        label: &str,
        event: &NostrTransportEvent,
    ) -> Result<(), AppError> {
        self.adopt_relay_list_replication_events(label, std::slice::from_ref(event))
    }

    /// Have a recorded replication follow all signed relay lists in `events`
    /// atomically under the replication lock, before anything sends them.
    /// Nothing is recorded when no replication is active.
    pub(crate) fn adopt_relay_list_replication_events(
        &self,
        label: &str,
        events: &[NostrTransportEvent],
    ) -> Result<(), AppError> {
        let mut list_events = events
            .iter()
            .filter(|event| LIST_KINDS.contains(&event.kind))
            .peekable();
        if list_events.peek().is_none() {
            return Ok(());
        }
        let _state = self.relay_list_replication_state();
        let Some(mut replication) = self.load_relay_list_replication(label)? else {
            return Ok(());
        };
        for event in list_events {
            // A list from beyond the limit that is dated after the floor, or like
            // this one, is one that relays refused. This one takes its place.
            let floor = self.replaceable_identity_floor(label, &event.pubkey, event.kind)?;
            replication.events.retain(|recorded| {
                recorded.kind != event.kind
                    || !self.beyond_future_limit(recorded.created_at)
                    || (recorded.created_at <= floor && recorded.created_at != event.created_at)
            });
            replication.adopt(event.clone());
        }
        self.store_relay_list_replication(label, Some(&replication))
    }

    /// Both recorded signed lists, when a replication records both.
    pub(crate) fn recorded_relay_lists(
        &self,
        label: &str,
    ) -> Result<Option<Vec<NostrTransportEvent>>, AppError> {
        let _state = self.relay_list_replication_state();
        Ok(self
            .load_relay_list_replication(label)?
            .filter(Replication::has_both_lists)
            .map(|replication| replication.events))
    }

    /// When maintenance should next run [`Self::replicate_relay_lists`], in
    /// unix seconds; `None` while nothing is owed or setup still owns it.
    pub(crate) fn relay_list_replication_due_at(
        &self,
        label: &str,
    ) -> Result<Option<u64>, AppError> {
        if self.account_home().account_setup_state(label)?.is_some()
            || self.account_home().relay_list_replication(label)?.is_none()
        {
            return Ok(None);
        }
        Ok(Some(
            self.relay_list_replication_retry_at(label)
                .unwrap_or_default(),
        ))
    }

    /// When a setup whose last pass left the relay lists unserved should read
    /// them back again, in unix seconds.
    pub(crate) fn relay_list_replication_retry_at(&self, label: &str) -> Option<u64> {
        self.relay_list_replication_state()
            .backoff
            .get(label)
            .map(|(_, next_attempt_at)| *next_attempt_at)
    }

    /// One bounded pass of reading back, resending and reading back again
    /// (module docs). Owed work stays recorded for the next pass; a pass that
    /// fails or leaves the lists owed pushes the next one back.
    pub(crate) async fn replicate_relay_lists(
        &self,
        label: &str,
    ) -> Result<RelayListAvailability, AppError> {
        let pass = self.replicate_relay_lists_once(label).await;
        if pass.is_err() {
            self.relay_list_replication_state().back_off(self, label);
        }
        pass
    }

    async fn replicate_relay_lists_once(
        &self,
        label: &str,
    ) -> Result<RelayListAvailability, AppError> {
        let account = self.account_home().account(label)?;
        let account_id_hex = account.account_id_hex.as_str();
        let owing = {
            let _state = self.relay_list_replication_state();
            let Some(replication) = self.load_relay_list_replication(label)? else {
                return Ok(RelayListAvailability::Untracked);
            };
            replication.owing().cloned().collect::<Vec<_>>()
        };
        if !owing.is_empty() {
            let read = self.read_relay_lists(account_id_hex, owing).await;
            let resends = self
                .observe_relay_lists(label, account_id_hex, &read.records)?
                .map(|replication| replication.resends(&read.finished))
                .unwrap_or_default();
            if !resends.is_empty() {
                match self.resend_relay_lists(&account, &resends).await {
                    // An acknowledgement is not availability: read again.
                    Ok(()) => {
                        let resent = resends
                            .iter()
                            .flat_map(|request| request.endpoints.iter().cloned())
                            .collect::<BTreeSet<_>>()
                            .into_iter()
                            .collect();
                        let read = self.read_relay_lists(account_id_hex, resent).await;
                        self.observe_relay_lists(label, account_id_hex, &read.records)?;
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
        let setup_open = self.account_home().account_setup_state(label)?.is_some();
        let mut state = self.relay_list_replication_state();
        let Some(replication) = self.load_relay_list_replication(label)? else {
            return Ok(RelayListAvailability::Untracked);
        };
        let availability = replication.availability();
        let owing = replication.owing().count();
        if owing == 0 && !setup_open {
            self.store_relay_list_replication(label, None)?;
        }
        // Setup waits only while the lists are unserved; relays still owing
        // once they are served are maintenance's, after setup.
        if owing == 0 || (setup_open && availability == RelayListAvailability::Served) {
            state.backoff.remove(label);
        } else {
            state.back_off(self, label);
        }
        tracing::debug!(
            target: "marmot_app",
            method = "replicate_relay_lists",
            owing,
            served = availability == RelayListAvailability::Served,
            "relay-list replication pass finished"
        );
        Ok(availability)
    }

    /// Apply `records` to the record as it is now, and return it after.
    fn observe_relay_lists(
        &self,
        label: &str,
        account_id_hex: &str,
        records: &[DirectoryRelayEventRecord],
    ) -> Result<Option<Replication>, AppError> {
        let _state = self.relay_list_replication_state();
        let Some(mut replication) = self.load_relay_list_replication(label)? else {
            return Ok(None);
        };
        replication.observe(account_id_hex, records);
        self.store_relay_list_replication(label, Some(&replication))?;
        Ok(Some(replication))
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
        let events = resends.iter().map(|resend| &resend.event);
        self.record_replaceable_answers(&account.label, events.zip(&outcomes));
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

    /// Read both lists from `endpoints`, [`READ_BATCH`] relays per request.
    /// A batch that errors or times out finishes none of its relays.
    async fn read_relay_lists(
        &self,
        account_id_hex: &str,
        endpoints: Vec<TransportEndpoint>,
    ) -> Readback {
        let reads = endpoints.chunks(READ_BATCH).map(|batch| {
            tokio::time::timeout(
                READBACK_WAIT,
                self.inner
                    .relay_plane
                    .fetch_directory_events_with_completion(
                        batch.to_vec(),
                        list_queries(account_id_hex),
                    ),
            )
        });
        let mut readback = Readback::default();
        for read in futures::future::join_all(reads).await {
            match read {
                Ok(Ok(outcome)) => {
                    readback.records.extend(outcome.records);
                    readback.finished.extend(outcome.complete_endpoints);
                }
                Ok(Err(_)) | Err(_) => tracing::debug!(
                    target: "marmot_app",
                    method = "read_relay_lists",
                    timed_out = read.is_err(),
                    "relay-list readback did not finish"
                ),
            }
        }
        readback
    }

    /// Load the record; call with the replication lock held.
    fn load_relay_list_replication(&self, label: &str) -> Result<Option<Replication>, AppError> {
        let Some(bytes) = self.account_home().relay_list_replication(label)? else {
            return Ok(None);
        };
        match serde_json::from_slice(&bytes) {
            Ok(replication) => Ok(Some(replication)),
            // Unreadable owed work cannot be done; drop it rather than fail
            // every pass.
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

    /// Store the record; call with the replication lock held.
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

impl RelayListReplicationState {
    /// Push `label`'s next pass back: from a second during setup, or a minute
    /// after it, doubling per pass up to an hour.
    fn back_off(&mut self, app: &MarmotApp, label: &str) {
        let base = match app.account_home().account_setup_state(label) {
            Ok(Some(_)) => SETUP_RETRY_BASE_SECS,
            _ => RETRY_BASE_SECS,
        };
        let (failed_passes, next_attempt_at) = self.backoff.entry(label.to_owned()).or_default();
        *failed_passes = failed_passes.saturating_add(1);
        let wait = base
            .saturating_mul(1_u64 << failed_passes.saturating_sub(1).min(16))
            .min(RETRY_MAX_SECS);
        *next_attempt_at = crate::unix_now_seconds().saturating_add(wait);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inbox_list(id: &str, created_at: u64) -> NostrTransportEvent {
        NostrTransportEvent {
            id: id.repeat(32),
            pubkey: "aa".repeat(32),
            created_at,
            kind: KIND_MARMOT_INBOX_RELAY_LIST,
            tags: Vec::new(),
            content: String::new(),
            sig: None,
        }
    }

    /// The configured relays and the published list can spell one relay with
    /// and without a root slash. As two targets it would owe the lists twice.
    #[test]
    fn a_relay_spelled_with_and_without_a_slash_is_one_target() {
        let configured = TransportEndpoint("wss://relay.example".into());
        let published = TransportEndpoint("wss://relay.example/".into());
        let replication = Replication::new(&[configured], &[published]);
        assert_eq!(replication.targets.len(), 1);
        assert!(replication.targets[0].advertised);
    }

    /// Relays keep the lower id of two lists signed in the same second, so
    /// replication owes that one whichever it learns of first; a later list
    /// still replaces either.
    #[test]
    fn a_same_second_tie_keeps_the_lower_id_in_either_order() {
        let route = [TransportEndpoint("wss://relay.example".into())];
        for order in [["bb", "aa"], ["aa", "bb"]] {
            let mut replication = Replication::new(&route, &route);
            for id in order {
                replication.adopt(inbox_list(id, 100));
            }
            assert_eq!(
                replication.event(KIND_MARMOT_INBOX_RELAY_LIST).unwrap().id,
                "aa".repeat(32),
                "learned in order {order:?}"
            );
        }
        let mut replication = Replication::new(&route, &route);
        replication.adopt(inbox_list("aa", 100));
        replication.adopt(inbox_list("bb", 101));
        assert_eq!(
            replication.event(KIND_MARMOT_INBOX_RELAY_LIST).unwrap().id,
            "bb".repeat(32)
        );
    }
}

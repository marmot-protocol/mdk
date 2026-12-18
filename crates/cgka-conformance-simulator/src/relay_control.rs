//! Simulator-owned retained-relay recording and reversible query visibility.
//!
//! The control is deliberately outside production transport code. Scenario
//! adapters use successful relay admission order to associate immediate MLS
//! publications with stable action ids, then temporarily remove selected
//! events from retained queries without tombstoning the underlying event.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroUsize;
use std::sync::Arc;

use futures::future::BoxFuture;
use nostr::prelude::{Event, EventId, Filter, Kind};
use nostr_database::{
    DatabaseEventStatus, Features, NostrDatabase, SaveEventStatus, error::Error as DatabaseError,
};
use nostr_memory::MemoryDatabase;
use nostr_sdk::local_relay::{LocalRelay, LocalRelayBuilder, RateLimit};
use tokio::sync::Mutex;
use tokio::time::{Duration, Instant, sleep};

use crate::ScenarioMessageSelectorV2;

pub(crate) const RELAY_ACTION_PUBLICATION_TIMEOUT: Duration = Duration::from_secs(30);

/// Campaigns reuse connections for sustained publishing and history sweeps.
/// Neither should exhaust the SDK's per-minute event, query, or frame budgets.
pub fn harness_relay_builder() -> LocalRelayBuilder {
    LocalRelay::builder()
        .rate_limit(RateLimit {
            notes_per_minute: u32::MAX,
            ..RateLimit::default()
        })
        .queries_per_minute(u32::MAX)
        .messages_per_minute(u32::MAX)
        .max_event_size(crate::app_runtime::HARNESS_RELAY_MAX_EVENT_BYTES as usize)
        .max_negentropy_items(75_000)
}

#[derive(Debug)]
struct RecordingRelayDatabase {
    inner: MemoryDatabase,
    publication_log: Arc<Mutex<Vec<Event>>>,
    hidden_event_ids: Arc<Mutex<BTreeSet<EventId>>>,
}

impl NostrDatabase for RecordingRelayDatabase {
    fn backend(&self) -> &'static str {
        self.inner.backend()
    }

    fn features(&self) -> Features {
        self.inner.features()
    }

    fn save_event<'a>(
        &'a self,
        event: &'a Event,
    ) -> BoxFuture<'a, Result<SaveEventStatus, DatabaseError>> {
        Box::pin(async move {
            let mut publication_log = self.publication_log.lock().await;
            let status = self.inner.save_event(event).await?;
            if status.is_success() {
                publication_log.push(event.clone());
            }
            Ok(status)
        })
    }

    fn check_id<'a>(
        &'a self,
        event_id: &'a EventId,
    ) -> BoxFuture<'a, Result<DatabaseEventStatus, DatabaseError>> {
        Box::pin(async move {
            if self.hidden_event_ids.lock().await.contains(event_id) {
                return Ok(DatabaseEventStatus::NotExistent);
            }
            self.inner.check_id(event_id).await
        })
    }

    fn event_by_id<'a>(
        &'a self,
        event_id: &'a EventId,
    ) -> BoxFuture<'a, Result<Option<Event>, DatabaseError>> {
        Box::pin(async move {
            if self.hidden_event_ids.lock().await.contains(event_id) {
                return Ok(None);
            }
            self.inner.event_by_id(event_id).await
        })
    }

    fn count(&self, filter: Filter) -> BoxFuture<'_, Result<usize, DatabaseError>> {
        Box::pin(async move { Ok(self.query(filter).await?.len()) })
    }

    fn query(&self, mut filter: Filter) -> BoxFuture<'_, Result<BTreeSet<Event>, DatabaseError>> {
        Box::pin(async move {
            let hidden = self.hidden_event_ids.lock().await;
            if hidden.is_empty() {
                return self.inner.query(filter).await;
            }
            // Fetch enough extra rows to fill a page even if the newest events are hidden.
            let limit = filter.limit;
            filter.limit = limit.map(|n| n.saturating_add(hidden.len()));
            let mut events = self.inner.query(filter).await?;
            let mut remaining = limit.unwrap_or(usize::MAX);
            events.retain(|event| {
                if remaining == 0 || hidden.contains(&event.id) {
                    return false;
                }
                remaining -= 1;
                true
            });
            Ok(events)
        })
    }

    fn delete(&self, filter: Filter) -> BoxFuture<'_, Result<(), DatabaseError>> {
        self.inner.delete(filter)
    }

    fn wipe(&self) -> BoxFuture<'_, Result<(), DatabaseError>> {
        self.inner.wipe()
    }
}

#[derive(Clone, Debug)]
pub(crate) struct SequencedRelayEvent {
    publication_sequence: usize,
    event: Event,
}

pub(crate) type RelayActionEvents = BTreeMap<String, Vec<SequencedRelayEvent>>;

#[derive(Clone, Copy, Debug)]
pub(crate) struct RelayControlError {
    pub code: &'static str,
    pub message: &'static str,
}

pub(crate) struct RelayActionExpectation<'a> {
    pub include_welcomes: bool,
    pub expected_publications: usize,
    pub expected_event_ids: &'a [String],
    pub timeout: Duration,
}

#[derive(Clone, Debug)]
pub(crate) struct RelayControl {
    publication_log: Arc<Mutex<Vec<Event>>>,
    hidden_event_ids: Arc<Mutex<BTreeSet<EventId>>>,
}

impl RelayControl {
    pub fn new() -> Self {
        Self {
            publication_log: Arc::new(Mutex::new(Vec::new())),
            hidden_event_ids: Arc::new(Mutex::new(BTreeSet::new())),
        }
    }

    pub fn relay_builder(&self) -> LocalRelayBuilder {
        harness_relay_builder().database(self.recording_database())
    }

    fn recording_database(&self) -> RecordingRelayDatabase {
        RecordingRelayDatabase {
            inner: MemoryDatabase::bounded(NonZeroUsize::new(75_000).unwrap()),
            publication_log: Arc::clone(&self.publication_log),
            hidden_event_ids: Arc::clone(&self.hidden_event_ids),
        }
    }

    pub async fn publication_cursor(&self) -> usize {
        self.publication_log.lock().await.len()
    }

    pub async fn diagnostic_publications(&self) -> Vec<Event> {
        self.publication_log.lock().await.clone()
    }

    pub async fn record_action_events(
        &self,
        action_events: &mut RelayActionEvents,
        action_id: &str,
        before: usize,
        include_welcomes: bool,
    ) -> Result<usize, RelayControlError> {
        let publication_log = self.publication_log.lock().await;
        if before > publication_log.len() {
            return Err(RelayControlError {
                code: "relay_publication_cursor_invalid",
                message: "the retained relay publication cursor moved backwards",
            });
        }
        let mut events = publication_log[before..]
            .iter()
            .enumerate()
            .filter(|(_, event)| {
                event.kind == Kind::MlsGroupMessage
                    || (include_welcomes && event.kind == Kind::GiftWrap)
            })
            .map(|(offset, event)| SequencedRelayEvent {
                publication_sequence: before + offset,
                event: event.clone(),
            })
            .collect::<Vec<_>>();
        events.sort_by_key(|event| event.publication_sequence);
        let recorded = events.len();
        action_events.insert(action_id.to_owned(), events);
        Ok(recorded)
    }

    /// Event ids of the action-addressable publications admitted since
    /// `before`, in admission order. This never waits: a publisher that met
    /// its acknowledgement quorum elsewhere may never reach this relay.
    pub async fn action_publication_ids(
        &self,
        before: usize,
        include_welcomes: bool,
    ) -> Result<Vec<String>, RelayControlError> {
        let publication_log = self.publication_log.lock().await;
        if before > publication_log.len() {
            return Err(RelayControlError {
                code: "relay_publication_cursor_invalid",
                message: "the retained relay publication cursor moved backwards",
            });
        }
        Ok(publication_log[before..]
            .iter()
            .filter(|event| {
                event.kind == Kind::MlsGroupMessage
                    || (include_welcomes && event.kind == Kind::GiftWrap)
            })
            .map(|event| event.id.to_hex())
            .collect())
    }

    /// Attribute to `action_id` exactly the admitted publications whose ids
    /// are in `event_ids`, in admission order, and return how many there were.
    pub async fn record_action_publication_ids(
        &self,
        action_events: &mut RelayActionEvents,
        action_id: &str,
        before: usize,
        include_welcomes: bool,
        event_ids: &BTreeSet<String>,
    ) -> Result<usize, RelayControlError> {
        self.record_action_events(action_events, action_id, before, include_welcomes)
            .await?;
        let mut seen = BTreeSet::new();
        let events = action_events.entry(action_id.to_owned()).or_default();
        events.retain(|event| {
            event_ids.contains(&event.event.id.to_hex()) && seen.insert(event.event.id)
        });
        Ok(events.len())
    }

    pub async fn wait_for_action_events(
        &self,
        action_events: &mut RelayActionEvents,
        action_id: &str,
        before: usize,
        expectation: RelayActionExpectation<'_>,
    ) -> Result<(), RelayControlError> {
        self.wait_for_action_events_inner(action_events, action_id, before, expectation, false)
            .await
    }

    /// Correlate an action with a complete set of public transport identities.
    /// Other runtime work can publish in the same interval; those events stay
    /// on the relay but must never become targets of this action's selectors.
    pub async fn wait_for_exact_action_events(
        &self,
        action_events: &mut RelayActionEvents,
        action_id: &str,
        before: usize,
        expectation: RelayActionExpectation<'_>,
    ) -> Result<(), RelayControlError> {
        self.wait_for_action_events_inner(action_events, action_id, before, expectation, true)
            .await
    }

    async fn wait_for_action_events_inner(
        &self,
        action_events: &mut RelayActionEvents,
        action_id: &str,
        before: usize,
        expectation: RelayActionExpectation<'_>,
        exact_identity: bool,
    ) -> Result<(), RelayControlError> {
        let RelayActionExpectation {
            include_welcomes,
            expected_publications,
            expected_event_ids,
            timeout,
        } = expectation;
        if expected_event_ids.len() > expected_publications {
            return Err(RelayControlError {
                code: "relay_action_publication_identity_count_mismatch",
                message: "the action's expected relay event ids do not match its publication count",
            });
        }
        let expected_event_ids = expected_event_ids.iter().cloned().collect::<BTreeSet<_>>();
        if exact_identity && expected_event_ids.len() != expected_publications {
            return Err(RelayControlError {
                code: "relay_action_publication_identity_count_mismatch",
                message: "exact action correlation requires every publication identity",
            });
        }
        let deadline = Instant::now() + timeout;
        loop {
            self.record_action_events(action_events, action_id, before, include_welcomes)
                .await?;
            if exact_identity {
                let mut seen = BTreeSet::new();
                if let Some(events) = action_events.get_mut(action_id) {
                    events.retain(|event| {
                        expected_event_ids.contains(&event.event.id.to_hex())
                            && seen.insert(event.event.id)
                    });
                }
            }
            let recorded = action_events.get(action_id).map_or(0, Vec::len);
            let observed_event_ids = action_events
                .get(action_id)
                .into_iter()
                .flatten()
                .map(|event| event.event.id.to_hex())
                .collect::<BTreeSet<_>>();
            if expected_event_ids.len() == expected_publications
                && observed_event_ids
                    .iter()
                    .any(|event_id| !expected_event_ids.contains(event_id))
            {
                return Err(RelayControlError {
                    code: "relay_action_publication_identity_mismatch",
                    message: "a retained relay event admitted after the action cursor was not published by that action",
                });
            }
            if recorded == expected_publications
                && expected_event_ids.is_subset(&observed_event_ids)
            {
                return Ok(());
            }
            if recorded > expected_publications {
                return Err(RelayControlError {
                    code: "relay_action_publication_count_mismatch",
                    message: "the process action published more retained relay events than expected",
                });
            }
            if Instant::now() >= deadline {
                return Err(RelayControlError {
                    code: "relay_action_publication_timeout",
                    message: "the action's expected retained relay publications were not admitted before the deadline",
                });
            }
            sleep(Duration::from_millis(10)).await;
        }
    }

    /// Like [`Self::wait_for_action_events`], but admitted events beyond the
    /// expected count are tolerated and the admitted count is returned. Use it
    /// for concurrently issued commands: convergence may legitimately publish
    /// recovery commits inside the window, and a rejected command may have
    /// reached the relay before failing, so an exact count is not a meaningful
    /// correlation there. The accepted publications must still all appear.
    pub async fn wait_for_at_least_action_events(
        &self,
        action_events: &mut RelayActionEvents,
        action_id: &str,
        before: usize,
        expectation: RelayActionExpectation<'_>,
    ) -> Result<usize, RelayControlError> {
        let RelayActionExpectation {
            include_welcomes,
            expected_publications,
            expected_event_ids,
            timeout,
        } = expectation;
        if expected_event_ids.len() > expected_publications {
            return Err(RelayControlError {
                code: "relay_action_publication_identity_count_mismatch",
                message: "the action's expected relay event ids do not match its publication count",
            });
        }
        let expected_event_ids = expected_event_ids.iter().cloned().collect::<BTreeSet<_>>();
        let deadline = Instant::now() + timeout;
        loop {
            let recorded = self
                .record_action_events(action_events, action_id, before, include_welcomes)
                .await?;
            let observed_event_ids = action_events
                .get(action_id)
                .into_iter()
                .flatten()
                .map(|event| event.event.id.to_hex())
                .collect::<BTreeSet<_>>();
            if recorded >= expected_publications
                && expected_event_ids.is_subset(&observed_event_ids)
            {
                return Ok(recorded);
            }
            if Instant::now() >= deadline {
                return Err(RelayControlError {
                    code: "relay_action_publication_timeout",
                    message: "the action's expected retained relay publications were not admitted before the deadline",
                });
            }
            sleep(Duration::from_millis(10)).await;
        }
    }

    pub async fn set_action_event_visibility(
        &self,
        action_events: &RelayActionEvents,
        selector: &ScenarioMessageSelectorV2,
        visible: bool,
    ) -> Result<(), RelayControlError> {
        if selector.publication.is_some() || selector.sender.is_some() || selector.class.is_some() {
            return Err(RelayControlError {
                code: "unsupported_relay_selector",
                message: "the retained relay gate requires an action_id-only selector",
            });
        }
        let action_id = selector.action_id.as_deref().ok_or(RelayControlError {
            code: "missing_relay_action_id",
            message: "the retained relay gate requires an action id",
        })?;
        let event_id = action_events
            .get(action_id)
            .and_then(|events| events.get(selector.occurrence))
            .map(|event| event.event.id)
            .ok_or(RelayControlError {
                code: "relay_event_not_found",
                message: "no immediately published group-message or Welcome relay event matched the scenario action; deferred publications are not action-addressable on this adapter",
            })?;
        let mut hidden_event_ids = self.hidden_event_ids.lock().await;
        if visible {
            if !hidden_event_ids.remove(&event_id) {
                return Err(RelayControlError {
                    code: "relay_event_not_removed",
                    message: "the selected event is not currently hidden from the relay",
                });
            }
        } else if !hidden_event_ids.insert(event_id) {
            return Err(RelayControlError {
                code: "relay_event_already_removed",
                message: "the selected event is already hidden from the relay",
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use nostr::prelude::{EventBuilder, FinalizeEvent, Keys, Timestamp};
    use nostr_sdk::prelude::Client;

    use super::*;

    #[tokio::test]
    async fn harness_relay_admits_sustained_writes_on_one_connection() {
        let relay = harness_relay_builder().build();
        relay.run().await.unwrap();
        let url = relay.url().await.to_string();
        let client = Client::default();
        client.add_relay(&url).await.unwrap();
        client.connect().await;
        let keys = Keys::generate();
        for index in 0..200 {
            let content = if index == 0 {
                "x".repeat(64 * 1024)
            } else {
                format!("sustained {index}")
            };
            let event = EventBuilder::new(Kind::TextNote, content)
                .finalize(&keys)
                .unwrap();
            let output = client.send_event(&event).to([&url]).await.unwrap();
            assert!(
                output.success.len() == 1 && output.failed.is_empty(),
                "event {index} was refused: {:?}",
                output.failed
            );
        }
    }

    #[tokio::test]
    async fn recording_database_preserves_successful_relay_admission_order() {
        let control = RelayControl::new();
        let database = control.recording_database();
        let keys = Keys::generate();
        let first = EventBuilder::new(Kind::MlsGroupMessage, "first admitted")
            .custom_created_at(Timestamp::from_secs(200))
            .finalize(&keys)
            .unwrap();
        let second = EventBuilder::new(Kind::MlsGroupMessage, "second admitted")
            .custom_created_at(Timestamp::from_secs(100))
            .finalize(&keys)
            .unwrap();

        assert!(database.save_event(&first).await.unwrap().is_success());
        assert!(database.save_event(&second).await.unwrap().is_success());
        assert!(!database.save_event(&first).await.unwrap().is_success());

        let recorded = control.publication_log.lock().await;
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[0].id, first.id);
        assert_eq!(recorded[1].id, second.id);
        drop(recorded);

        control.hidden_event_ids.lock().await.insert(first.id);
        assert_eq!(
            database.check_id(&first.id).await.unwrap(),
            DatabaseEventStatus::NotExistent
        );
        assert!(database.event_by_id(&first.id).await.unwrap().is_none());
        let one_group_event = Filter::new().kind(Kind::MlsGroupMessage).limit(1);
        assert_eq!(database.count(one_group_event.clone()).await.unwrap(), 1);
        assert_eq!(
            database
                .query(one_group_event.clone())
                .await
                .unwrap()
                .first()
                .map(|event| event.id),
            Some(second.id),
            "the query limit must be applied after hidden events are filtered"
        );

        assert!(control.hidden_event_ids.lock().await.remove(&first.id));
        assert_eq!(
            database
                .query(one_group_event)
                .await
                .unwrap()
                .first()
                .map(|event| event.id),
            Some(first.id),
            "restoring visibility must expose the original retained event"
        );
    }

    #[tokio::test]
    async fn delayed_welcome_remains_addressable_as_its_actions_explicit_occurrence() {
        let control = RelayControl::new();
        let database = Arc::new(control.recording_database());
        let keys = Keys::generate();
        let group_message = EventBuilder::new(Kind::MlsGroupMessage, "commit")
            .finalize(&keys)
            .unwrap();
        let welcome = EventBuilder::new(Kind::GiftWrap, "welcome")
            .finalize(&keys)
            .unwrap();
        assert!(
            database
                .save_event(&group_message)
                .await
                .unwrap()
                .is_success()
        );

        let mut action_events = RelayActionEvents::new();
        assert_eq!(
            control
                .record_action_events(&mut action_events, "invite", 0, true)
                .await
                .unwrap(),
            1
        );
        let delayed_database = Arc::clone(&database);
        let delayed_welcome = welcome.clone();
        let delayed_admission = tokio::spawn(async move {
            sleep(Duration::from_millis(25)).await;
            assert!(
                delayed_database
                    .save_event(&delayed_welcome)
                    .await
                    .unwrap()
                    .is_success()
            );
        });
        control
            .wait_for_action_events(
                &mut action_events,
                "invite",
                0,
                RelayActionExpectation {
                    include_welcomes: true,
                    expected_publications: 2,
                    expected_event_ids: &[],
                    timeout: Duration::from_secs(1),
                },
            )
            .await
            .unwrap();
        delayed_admission.await.unwrap();

        let selector = ScenarioMessageSelectorV2 {
            action_id: Some("invite".into()),
            occurrence: 1,
            ..Default::default()
        };
        control
            .set_action_event_visibility(&action_events, &selector, false)
            .await
            .unwrap();
        assert!(database.event_by_id(&welcome.id).await.unwrap().is_none());
        assert!(
            database
                .event_by_id(&group_message.id)
                .await
                .unwrap()
                .is_some()
        );
        control
            .set_action_event_visibility(&action_events, &selector, true)
            .await
            .unwrap();
        assert!(database.event_by_id(&welcome.id).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn exact_action_identity_waits_for_its_event_and_excludes_concurrent_work() {
        let control = RelayControl::new();
        let database = control.recording_database();
        let keys = Keys::generate();
        let maintenance = EventBuilder::new(Kind::MlsGroupMessage, "queued maintenance")
            .finalize(&keys)
            .unwrap();
        let current = EventBuilder::new(Kind::MlsGroupMessage, "current action")
            .finalize(&keys)
            .unwrap();
        database.save_event(&maintenance).await.unwrap();
        let expected_ids = [current.id.to_hex()];
        let expectation = || RelayActionExpectation {
            include_welcomes: false,
            expected_publications: 1,
            expected_event_ids: &expected_ids,
            timeout: Duration::ZERO,
        };
        let mut actions = RelayActionEvents::new();
        let error = control
            .wait_for_exact_action_events(&mut actions, "current", 0, expectation())
            .await
            .unwrap_err();
        assert_eq!(error.code, "relay_action_publication_timeout");
        assert!(actions["current"].is_empty());

        database.save_event(&current).await.unwrap();
        control
            .wait_for_exact_action_events(&mut actions, "current", 0, expectation())
            .await
            .unwrap();
        assert_eq!(actions["current"].len(), 1);
        assert_eq!(actions["current"][0].event.id, current.id);
        assert_eq!(actions["current"][0].publication_sequence, 1);
        let selector = ScenarioMessageSelectorV2 {
            action_id: Some("current".into()),
            occurrence: 0,
            ..Default::default()
        };
        control
            .set_action_event_visibility(&actions, &selector, false)
            .await
            .unwrap();
        assert!(database.event_by_id(&current.id).await.unwrap().is_none());
        assert!(
            database
                .event_by_id(&maintenance.id)
                .await
                .unwrap()
                .is_some()
        );

        let error = control
            .wait_for_exact_action_events(
                &mut actions,
                "incomplete",
                0,
                RelayActionExpectation {
                    include_welcomes: false,
                    expected_publications: 1,
                    expected_event_ids: &[],
                    timeout: Duration::ZERO,
                },
            )
            .await
            .unwrap_err();
        assert_eq!(
            error.code,
            "relay_action_publication_identity_count_mismatch"
        );
    }

    #[tokio::test]
    async fn action_identity_rejects_a_delayed_publication_from_an_earlier_action() {
        let control = RelayControl::new();
        let database = control.recording_database();
        let keys = Keys::generate();
        let delayed_prior = EventBuilder::new(Kind::MlsGroupMessage, "prior action")
            .finalize(&keys)
            .unwrap();
        let current = EventBuilder::new(Kind::MlsGroupMessage, "current action")
            .finalize(&keys)
            .unwrap();
        assert!(
            database
                .save_event(&delayed_prior)
                .await
                .unwrap()
                .is_success()
        );

        let error = control
            .wait_for_action_events(
                &mut RelayActionEvents::new(),
                "current",
                0,
                RelayActionExpectation {
                    include_welcomes: false,
                    expected_publications: 1,
                    expected_event_ids: &[current.id.to_hex()],
                    timeout: Duration::from_secs(1),
                },
            )
            .await
            .unwrap_err();

        assert_eq!(error.code, "relay_action_publication_identity_mismatch");
    }

    #[tokio::test]
    async fn at_least_waiter_requires_accepted_ids_but_tolerates_additional_admissions() {
        let control = RelayControl::new();
        let database = control.recording_database();
        let keys = Keys::generate();
        let accepted = EventBuilder::new(Kind::MlsGroupMessage, "accepted commit")
            .finalize(&keys)
            .unwrap();
        let recovery = EventBuilder::new(Kind::MlsGroupMessage, "convergence recovery")
            .finalize(&keys)
            .unwrap();
        let welcome = EventBuilder::new(Kind::GiftWrap, "early welcome")
            .finalize(&keys)
            .unwrap();
        for event in [&recovery, &welcome] {
            assert!(database.save_event(event).await.unwrap().is_success());
        }
        let accepted_ids = [accepted.id.to_hex()];
        let expectation = || RelayActionExpectation {
            include_welcomes: true,
            expected_publications: 1,
            expected_event_ids: &accepted_ids,
            timeout: Duration::from_millis(200),
        };

        // Two unrelated admissions do not satisfy the wait: the accepted
        // command's own event must appear.
        let mut action_events = RelayActionEvents::new();
        let missing = control
            .wait_for_at_least_action_events(&mut action_events, "race", 0, expectation())
            .await
            .unwrap_err();
        assert_eq!(missing.code, "relay_action_publication_timeout");

        // Once it does, the additional admissions are counted, not rejected,
        // where the exact waiter would report a count mismatch.
        assert!(database.save_event(&accepted).await.unwrap().is_success());
        let admitted = control
            .wait_for_at_least_action_events(&mut action_events, "race", 0, expectation())
            .await
            .unwrap();
        assert_eq!(admitted, 3);
        let exact = control
            .wait_for_action_events(&mut action_events, "race-exact", 0, expectation())
            .await
            .unwrap_err();
        assert_eq!(exact.code, "relay_action_publication_identity_mismatch");

        // A chat plus queued maintenance has two publications but only the
        // chat's known identity. Count correlation must still require that id.
        for (id, succeeds) in [(accepted.id.to_hex(), true), ("missing".to_owned(), false)] {
            let result = control
                .wait_for_action_events(
                    &mut RelayActionEvents::new(),
                    "chat-and-maintenance",
                    0,
                    RelayActionExpectation {
                        include_welcomes: false,
                        expected_publications: 2,
                        expected_event_ids: &[id],
                        timeout: Duration::from_millis(50),
                    },
                )
                .await;
            if succeeds {
                result.unwrap();
            } else {
                assert_eq!(result.unwrap_err().code, "relay_action_publication_timeout");
            }
        }

        // Both waiters refuse an id list longer than the publication count.
        let two_ids = [accepted.id.to_hex(), recovery.id.to_hex()];
        let inconsistent = control
            .wait_for_at_least_action_events(
                &mut action_events,
                "race-inconsistent",
                0,
                RelayActionExpectation {
                    include_welcomes: true,
                    expected_publications: 1,
                    expected_event_ids: &two_ids,
                    timeout: Duration::from_millis(50),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(
            inconsistent.code,
            "relay_action_publication_identity_count_mismatch"
        );
    }
}

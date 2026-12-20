//! Reading a pending commit back from the relays that may hold it (mdk#2332).
//!
//! One REQ per relay, for the exact event id with `limit` 1, sent on the
//! account's anonymous publish pool: no signer answers AUTH there, and its
//! events reach no ingest. Only a copy that verifies as the exact event
//! counts as found. An EOSE without it is a relay that answered and does not
//! hold it; anything else answers nothing.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::Duration;

use cgka_traits::{MemberId, TransportEndpoint, TransportReadBack};
use nostr_sdk::prelude::{EventId, Filter, RelayUrl};
use tokio::time::{Instant, timeout_at};
use tokio_util::sync::CancellationToken;
use transport_nostr_adapter::{FiniteEnd, FiniteLimits, FiniteReply, NostrSdkRelayClient};
use transport_nostr_peeler::NostrTransportEvent;

use crate::known_limits::event_json_bytes;
use crate::safety::{RelaySafetyPolicy, canonical_relay, same_relay};

/// The read-back REQs one account sends one relay in an hour, at most. A read
/// past the cap is not sent, and answers nothing.
pub(crate) const READ_BACK_REQS_PER_RELAY_HOUR: usize = 8;
const READ_BACK_WINDOW: Duration = Duration::from_secs(60 * 60);
/// How long one read waits for every relay it asks.
pub(crate) const READ_BACK_WAIT: Duration = Duration::from_secs(10);

/// The read-back REQs each account sent each relay in the last hour. It lives
/// on the relay plane, so every adapter for an account shares it.
#[derive(Default)]
pub(crate) struct ReadBackBudget(Mutex<HashMap<(MemberId, String), VecDeque<Instant>>>);

impl ReadBackBudget {
    /// Spend one of `account`'s reads of `relay`, in its canonical spelling,
    /// at `now`, or refuse when the last hour already spent them all.
    pub(crate) fn take(&self, account: &MemberId, relay: &str, now: Instant) -> bool {
        let mut sent = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        sent.retain(|_, times| {
            while times
                .front()
                .is_some_and(|&at| now.saturating_duration_since(at) >= READ_BACK_WINDOW)
            {
                times.pop_front();
            }
            !times.is_empty()
        });
        let times = sent.entry((account.clone(), relay.to_owned())).or_default();
        if times.len() >= READ_BACK_REQS_PER_RELAY_HOUR {
            return false;
        }
        times.push_back(now);
        true
    }
}

/// One read: an answer per endpoint, in order, and how many relays it sent a
/// REQ and how many returned the exact event.
pub(crate) struct ReadBackOutcome {
    pub(crate) answers: Vec<TransportReadBack>,
    pub(crate) requests: usize,
    pub(crate) found: usize,
}

/// Read `event` back from each of `endpoints` on `client`. An endpoint the
/// host-safety rule refuses, or one over the cap, is never asked. Spellings of
/// one relay share one REQ.
pub(crate) async fn read_back(
    client: &NostrSdkRelayClient,
    safety: &RelaySafetyPolicy,
    budget: &ReadBackBudget,
    account_id: &MemberId,
    event: &NostrTransportEvent,
    endpoints: &[TransportEndpoint],
) -> ReadBackOutcome {
    let mut outcome = ReadBackOutcome {
        answers: vec![TransportReadBack::NoAnswer; endpoints.len()],
        requests: 0,
        found: 0,
    };
    let Ok(frozen) = event.to_verified_nostr_event() else {
        return outcome;
    };
    let now = Instant::now();
    let mut asked: Vec<(TransportEndpoint, RelayUrl, Vec<usize>)> = Vec::new();
    for (index, endpoint) in endpoints.iter().enumerate() {
        let Some(relay) = safety.admitted_spelling(endpoint) else {
            continue;
        };
        let Ok(url) = RelayUrl::parse(relay.as_str()) else {
            continue;
        };
        if let Some((_, _, indexes)) = asked
            .iter_mut()
            .find(|(asked, _, _)| same_relay(&asked.0, &relay.0))
        {
            indexes.push(index);
        } else if budget.take(account_id, &canonical_relay(&relay.0), now) {
            asked.push((relay, url, vec![index]));
        }
    }
    if asked.is_empty() {
        return outcome;
    }
    // Room for the exact event however the relay serializes it; a copy past
    // this is not the event.
    let event_bytes = event_json_bytes(event).saturating_mul(2).max(4_096);
    outcome.requests = asked.len();
    let deadline = Instant::now() + READ_BACK_WAIT;
    let account = if client.is_multi_account() {
        let Ok(Some(account)) = timeout_at(deadline, client.account_relay_client(account_id)).await
        else {
            return outcome;
        };
        account
    } else {
        client.clone()
    };
    let Some(finite) = account.finite_requests() else {
        return outcome;
    };
    for (_, url, _) in &asked {
        if timeout_at(deadline, account.ensure_read_relay(url))
            .await
            .is_err()
        {
            return outcome;
        }
    }
    if timeout_at(deadline, account.client().connect())
        .await
        .is_err()
    {
        return outcome;
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return outcome;
    }
    let fetch_deadline = deadline - remaining.mul_f32(0.1);
    // A one-id REQ asks for at most one event, which no relay's limit can cut.
    let filter = Filter::new().ids([frozen.id]).limit(1);
    let cancel = CancellationToken::new();
    let replies = futures::future::join_all(asked.iter().map(|(_, url, _)| {
        let account = &account;
        let finite = &finite;
        let filter = &filter;
        let cancel = &cancel;
        async move {
            let Ok(Ok(Some(relay))) = timeout_at(fetch_deadline, account.client().relay(url)).await
            else {
                return None;
            };
            let limits = FiniteLimits {
                max_items: 1,
                max_event_bytes: event_bytes,
                timeout: fetch_deadline.saturating_duration_since(Instant::now()),
            };
            Some(
                finite
                    .fetch(&relay, vec![filter.clone()], limits, cancel)
                    .await,
            )
        }
    }))
    .await;
    for ((_, _, indexes), reply) in asked.iter().zip(replies) {
        let Some(reply) = reply else {
            continue;
        };
        let answer = answer_of(&reply, frozen.id);
        outcome.found += usize::from(answer == TransportReadBack::Found);
        for &index in indexes {
            outcome.answers[index] = answer;
        }
    }
    outcome
}

/// What one relay's answer says about the event `id` names. The SDK drops a
/// copy that fails verification before it gets here; this checks again.
pub(crate) fn answer_of(reply: &FiniteReply, id: EventId) -> TransportReadBack {
    if reply
        .events
        .iter()
        .any(|returned| returned.id == id && returned.verify().is_ok())
    {
        TransportReadBack::Found
    } else if reply.end == FiniteEnd::Eose {
        TransportReadBack::NotFound
    } else {
        TransportReadBack::NoAnswer
    }
}

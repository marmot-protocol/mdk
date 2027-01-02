//! Group traffic and the account key never meet on one relay connection: a
//! relay that saw both could tie the account to its groups (`nostr.md`,
//! "Relay session separation").

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cgka_traits::{
    GroupId, MemberId, TransportAccountActivation, TransportAdapter, TransportDelivery,
    TransportEndpoint, TransportGroupSubscription,
};
use nostr_sdk::prelude::{Event, Keys, PublicKey, RelayUrl};
use serde_json::{Value, json};
use tokio::sync::watch;
use tokio::time::timeout;
use tokio_tungstenite::accept_async;
use transport_nostr_adapter::compare::CompareRelay;
use transport_nostr_adapter::sweep::{
    SdkSweepRelay, SliceQuery, SliceReply, SweepRange, SweepRelay, SweepRoute,
};

use super::tests::{
    frozen, loopback_listener, loopback_plane, next_text_frame, receive_group, sdk_account_adapter,
    send_frames, send_stored_events, signed_group_event,
};
use super::*;

const ROUTE: [u8; 32] = [0xD5; 32];
const WAIT: Duration = Duration::from_secs(20);

/// Whom a relay serves. Each one challenges every connection as it opens.
#[derive(Clone, Copy)]
enum Serves {
    /// Any key that authenticated.
    AnyKey,
    /// This key only.
    Only(PublicKey),
}

/// What one connection carried.
#[derive(Clone, Default)]
struct Connection {
    /// The keys that signed its AUTH events, whatever the relay answered.
    auth: Vec<PublicKey>,
    /// Every REQ, NEG-OPEN and EVENT, those refused included.
    requests: Vec<Value>,
}

impl Connection {
    fn carries(&self, needle: &str) -> bool {
        self.requests
            .iter()
            .any(|request| request.to_string().contains(needle))
    }

    fn carries_group_traffic(&self) -> bool {
        ["\"#h\"", "\"kinds\":[445]", "\"kind\":445"]
            .iter()
            .any(|group| self.carries(group))
    }
}

/// A loopback relay that wants AUTH before it answers anything.
struct AuthRelay {
    endpoint: TransportEndpoint,
    connections: watch::Sender<Vec<Connection>>,
    group_events: Arc<Mutex<Vec<Value>>>,
    hang_up: watch::Sender<()>,
}

impl AuthRelay {
    async fn start(serves: Serves) -> Self {
        let (listener, endpoint) = loopback_listener().await;
        let relay = Self {
            endpoint,
            connections: watch::channel(Vec::new()).0,
            group_events: Arc::default(),
            hang_up: watch::channel(()).0,
        };
        let connections = relay.connections.clone();
        let group_events = relay.group_events.clone();
        let hang_up = relay.hang_up.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let connections = connections.clone();
                let group_events = group_events.clone();
                let mut hang_up = hang_up.subscribe();
                tokio::spawn(async move {
                    tokio::select! {
                        () = serve(stream, serves, connections, group_events) => {}
                        _ = hang_up.changed() => {}
                    }
                });
            }
        });
        relay
    }

    fn stores(&self, event: &Event) {
        self.group_events
            .lock()
            .unwrap()
            .push(serde_json::to_value(event).unwrap());
    }

    fn url(&self) -> RelayUrl {
        RelayUrl::parse(&self.endpoint.0).unwrap()
    }

    fn connections(&self) -> Vec<Connection> {
        self.connections.borrow().clone()
    }

    /// Waits until the connections opened so far satisfy `met`.
    async fn until(&self, what: &str, met: impl Fn(&[Connection]) -> bool) {
        let mut seen = self.connections.subscribe();
        let found = timeout(WAIT, seen.wait_for(|connections| met(connections))).await;
        assert!(found.is_ok(), "the relay never saw {what}");
    }

    /// No connection that carried group traffic ever saw the account's AUTH.
    fn assert_planes_apart(&self, account: PublicKey) {
        for (index, connection) in self.connections().iter().enumerate() {
            assert!(
                !(connection.carries_group_traffic() && connection.auth.contains(&account)),
                "connection {index} carried group traffic and the account key's AUTH"
            );
        }
    }
}

async fn serve(
    stream: tokio::net::TcpStream,
    serves: Serves,
    connections: watch::Sender<Vec<Connection>>,
    group_events: Arc<Mutex<Vec<Value>>>,
) {
    // A NIP-11 request is no relay session.
    let Ok(mut socket) = accept_async(stream).await else {
        return;
    };
    let mut index = 0;
    connections.send_modify(|all| {
        index = all.len();
        all.push(Connection::default());
    });
    let challenge = format!("challenge-{index}");
    let mut served = false;
    if send_frames(&mut socket, [json!(["AUTH", challenge])])
        .await
        .is_err()
    {
        return;
    }
    while let Some(frame) = next_text_frame(&mut socket).await {
        let sent = match frame[0].as_str() {
            Some("AUTH") => {
                let auth: Event = serde_json::from_value(frame[1].clone()).unwrap();
                auth.verify().unwrap();
                connections.send_modify(|all| all[index].auth.push(auth.pubkey));
                served = match serves {
                    Serves::AnyKey => true,
                    Serves::Only(key) => auth.pubkey == key,
                };
                let reason = if served { "" } else { "restricted: not you" };
                send_frames(&mut socket, [json!(["OK", auth.id, served, reason])]).await
            }
            Some("REQ") => {
                connections.send_modify(|all| all[index].requests.push(frame.clone()));
                let stored = if !served {
                    None
                } else if frame.to_string().contains("\"#h\"") {
                    Some(group_events.lock().unwrap().clone())
                } else {
                    Some(Vec::new())
                };
                match stored {
                    Some(events) => send_stored_events(&mut socket, &frame[1], &events).await,
                    None => {
                        let refused = json!(["CLOSED", frame[1], "auth-required: sign in"]);
                        send_frames(&mut socket, [refused]).await
                    }
                }
            }
            Some("EVENT") => {
                connections.send_modify(|all| all[index].requests.push(frame.clone()));
                let reason = if served { "" } else { "auth-required: sign in" };
                let answer = json!(["OK", frame[1]["id"], served, reason]);
                send_frames(&mut socket, [answer]).await
            }
            Some("NEG-OPEN") => {
                connections.send_modify(|all| all[index].requests.push(frame.clone()));
                let refused = json!(["NEG-ERR", frame[1], "blocked: no comparisons"]);
                send_frames(&mut socket, [refused]).await
            }
            _ => Ok(()),
        };
        if sent.is_err() {
            return;
        }
    }
}

/// A signed-in account reading its inbox and `groups` groups.
struct Account {
    plane: MarmotRelayPlane,
    adapter: MarmotRelayPlaneAccountAdapter,
    id: MemberId,
    key: PublicKey,
}

impl Account {
    async fn start(
        keys: Keys,
        inbox: &[&AuthRelay],
        group_relays: &[&AuthRelay],
        groups: u8,
    ) -> Self {
        let endpoints = |relays: &[&AuthRelay]| {
            relays
                .iter()
                .map(|relay| relay.endpoint.clone())
                .collect::<Vec<_>>()
        };
        let key = keys.public_key();
        let id = MemberId::new(key.to_bytes().to_vec());
        let plane = loopback_plane();
        plane
            .set_transport_signer(&id, Arc::new(keys))
            .await
            .unwrap();
        let adapter = sdk_account_adapter(&plane, &id);
        let activation = TransportAccountActivation {
            account_id: id.clone(),
            inbox_endpoints: endpoints(inbox),
            group_subscriptions: (0..groups)
                .map(|group| {
                    let mut route = ROUTE;
                    route[0] ^= group;
                    TransportGroupSubscription {
                        group_id: GroupId::new(vec![group; 16]),
                        transport_group_id: route.to_vec(),
                        endpoints: endpoints(group_relays),
                        retained_since: None,
                    }
                })
                .collect(),
            since: None,
        };
        timeout(WAIT, adapter.activate_account(activation))
            .await
            .expect("activation ends")
            .unwrap();
        Self {
            plane,
            adapter,
            id,
            key,
        }
    }

    /// Cuts each reconnect backoff short as soon as a connection drops.
    async fn keep_waking(&self) {
        let mut changes = self.plane.relay_liveness_changes().unwrap();
        loop {
            self.plane.wake_account_disconnected_relays(&self.id).await;
            changes.changed().await.unwrap();
        }
    }

    async fn receive(&self) -> TransportDelivery {
        timeout(WAIT, receive_group(&self.adapter))
            .await
            .expect("the group message arrives")
    }
}

/// An `#h` REQ the relay answered, on a connection of its own.
fn group_served(connections: &[Connection]) -> bool {
    connections
        .iter()
        .any(|connection| connection.carries("\"#h\"") && !connection.auth.is_empty())
}

/// The account's inbox and its group share a relay that challenges every
/// connection. The inbox answers with the account key, the group's connection
/// with a key that says nothing about the account, and both are served.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_group_reads_never_share_a_connection_with_the_account_key() {
    let relay = AuthRelay::start(Serves::AnyKey).await;
    let message = signed_group_event("live", &ROUTE);
    relay.stores(&message);
    let account = Account::start(Keys::generate(), &[&relay], &[&relay], 1).await;

    assert_eq!(account.receive().await.message, frozen(&message));
    relay
        .until("the inbox authenticate with the account key", |all| {
            all.iter()
                .any(|one| one.carries("[1059]") && one.auth.contains(&account.key))
        })
        .await;
    relay.assert_planes_apart(account.key);
    account.plane.shutdown().await;
}

/// A dropped connection comes back with its plane's credential, a new one for
/// the group, and the group's messages with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn group_reads_stay_off_the_account_key_after_a_reconnect() {
    let relay = AuthRelay::start(Serves::AnyKey).await;
    let first = signed_group_event("before", &ROUTE);
    relay.stores(&first);
    let account = Account::start(Keys::generate(), &[&relay], &[&relay], 1).await;
    assert_eq!(account.receive().await.message, frozen(&first));
    let opened = relay.connections().len();

    let second = signed_group_event("after", &ROUTE);
    relay.stores(&second);
    relay.hang_up.send_replace(());
    tokio::select! {
        // The relay replays what it stores, the first message included.
        () = async { while account.receive().await.message != frozen(&second) {} } => {}
        () = account.keep_waking() => {}
    }
    relay
        .until("both planes return", |all| {
            group_served(&all[opened..])
                && all[opened..]
                    .iter()
                    .any(|one| one.carries("[1059]") && one.auth.contains(&account.key))
        })
        .await;
    relay.assert_planes_apart(account.key);
    let connections = relay.connections();
    let group_keys = connections
        .iter()
        .filter(|one| one.carries_group_traffic())
        .flat_map(|one| one.auth.iter().copied())
        .collect::<Vec<_>>();
    assert!(group_keys.len() >= 2);
    assert_eq!(
        group_keys.iter().collect::<HashSet<_>>().len(),
        group_keys.len(),
        "a key that came back would tie the group's connections together"
    );
    account.plane.shutdown().await;
}

/// Backfill reads the account's history through the recovery runner's client:
/// slices, comparisons and reads by id, each on its plane's connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn history_reads_keep_to_their_planes_connection() {
    let relay = AuthRelay::start(Serves::AnyKey).await;
    let message = signed_group_event("history", &ROUTE);
    relay.stores(&message);
    let account = Account::start(Keys::generate(), &[&relay], &[&relay], 1).await;
    assert_eq!(account.receive().await.message, frozen(&message));

    let client = account
        .plane
        .account_history_relay_client(&account.id)
        .await
        .unwrap();
    let history = SdkSweepRelay::from_optional_caps(&client, relay.url(), None, WAIT / 4);
    let group = SweepRoute::Group {
        nostr_group_id: ROUTE,
    };
    let inbox = SweepRoute::Inbox {
        pubkey: account.key.to_bytes(),
    };
    let now = message.created_at.as_secs();
    for (route, expected) in [(group, vec![message.clone()]), (inbox, Vec::new())] {
        let query = SliceQuery {
            route,
            since: now - 10,
            until: now + 10,
            limit: Some(321),
        };
        let reply = history.fetch_slice(query).await;
        assert!(
            matches!(&reply, SliceReply::Answered { events, .. } if *events == expected),
            "{reply:?}"
        );
        let range = SweepRange {
            since: now - 10,
            until: now + 10,
        };
        history.compare(route, range, &[], 321).await;
        history.fetch_ids(route, range, &[message.id]).await;
    }

    relay.assert_planes_apart(account.key);
    for connection in relay.connections() {
        let count = |kind: &str, needle: &str| {
            connection
                .requests
                .iter()
                .filter(|request| request[0] == kind && request.to_string().contains(needle))
                .count()
        };
        // Both planes asked for all three, each on one connection.
        assert!(count("REQ", "\"limit\":321") >= 1);
        assert_eq!(count("NEG-OPEN", "\"limit\":321"), 1);
        assert!(count("REQ", &message.id.to_hex()) >= 1);
        assert_ne!(
            connection.carries_group_traffic(),
            connection.auth.contains(&account.key)
        );
    }
    account.plane.shutdown().await;
}

/// The app publishes group messages on a pool without a signer. The adapter's
/// own publish sends them on the group's connection, and a client that only
/// has the account key sends none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn group_publishes_never_reach_the_account_keys_connection() {
    let relay = AuthRelay::start(Serves::AnyKey).await;
    let keys = Keys::generate();
    let account = Account::start(keys.clone(), &[&relay], &[&relay], 1).await;
    relay.until("the group", group_served).await;
    let message = signed_group_event("published", &ROUTE);
    let event = NostrTransportEvent::from_nostr_event(&message).unwrap();
    let endpoints = std::slice::from_ref(&relay.endpoint);

    let root = account.plane.sdk_relay_client_for_test().unwrap();
    let sent = root
        .publish_event_for_account(&account.id, endpoints, &event, 1)
        .await
        .unwrap();
    assert_eq!(sent.accepted.len(), 1);

    let publisher = account
        .plane
        .account_publish_client(&account.key.to_hex(), Arc::new(keys));
    for refused in [
        publisher
            .publish_event_for_account(&account.id, endpoints, &event, 1)
            .await,
        root.publish_events_for_account(
            &account.id,
            &[NostrEventPublishRequest {
                endpoints: endpoints.to_vec(),
                event: event.clone(),
                required_acks: 1,
            }],
        )
        .await
        .remove(0),
    ] {
        assert!(
            matches!(&refused, Err(TransportAdapterError::Publish(reason))
                if reason.starts_with("refusing to send a kind-445")),
            "{refused:?}"
        );
    }

    relay.assert_planes_apart(account.key);
    let sent = relay
        .connections()
        .iter()
        .filter(|one| one.carries("\"kind\":445"))
        .count();
    assert_eq!(sent, 1);
    account.plane.shutdown().await;
}

/// A relay that serves the account's key alone refuses the group's reads, and
/// never gets that key for them. Its inbox and the group's other relay work on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_relay_that_wants_the_account_key_for_a_group_is_only_unavailable() {
    let keys = Keys::generate();
    let members_only = AuthRelay::start(Serves::Only(keys.public_key())).await;
    let open = AuthRelay::start(Serves::AnyKey).await;
    let message = signed_group_event("from the other relay", &ROUTE);
    members_only.stores(&signed_group_event("withheld", &ROUTE));
    open.stores(&message);
    let account = Account::start(keys, &[&members_only], &[&members_only, &open], 1).await;

    assert_eq!(account.receive().await.message, frozen(&message));
    members_only
        .until("the group's refused AUTH", group_served)
        .await;
    members_only
        .until("the inbox authenticate with the account key", |all| {
            all.iter()
                .any(|one| one.carries("[1059]") && one.auth.contains(&account.key))
        })
        .await;
    members_only.assert_planes_apart(account.key);
    open.assert_planes_apart(account.key);
    account.plane.shutdown().await;
}

/// Groups share their relays' connections, so the separation costs one more
/// connection for each relay that is both an inbox and a group relay, however
/// many groups there are.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn groups_share_one_connection_per_relay() {
    let shared = AuthRelay::start(Serves::AnyKey).await;
    let inbox_only = AuthRelay::start(Serves::AnyKey).await;
    let groups_only = AuthRelay::start(Serves::AnyKey).await;
    let account = Account::start(
        Keys::generate(),
        &[&shared, &inbox_only],
        &[&shared, &groups_only],
        5,
    )
    .await;

    shared
        .until("both planes", |all| {
            group_served(all) && all.iter().any(|one| one.carries("[1059]"))
        })
        .await;
    groups_only.until("the groups", group_served).await;
    inbox_only
        .until("the inbox", |all| {
            all.iter().any(|one| one.carries("[1059]"))
        })
        .await;
    assert_eq!(
        [&shared, &inbox_only, &groups_only].map(|relay| relay.connections().len()),
        [2, 1, 1]
    );
    account.plane.shutdown().await;
}

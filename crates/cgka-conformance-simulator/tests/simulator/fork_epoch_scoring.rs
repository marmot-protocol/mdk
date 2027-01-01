//! Members settle a late fork the same way whether or not they still retain
//! an older rival that lost (mdk#5127), over signed and sealed envelopes.

use cgka_conformance_simulator::{HarnessClient, TransportBus};
use cgka_traits::transport::TransportMessage;

use super::self_remove_clients;

/// Everything queued since the last call, kept out of every mailbox so the
/// scenario decides who gets it and when.
fn take(bus: &TransportBus) -> Vec<TransportMessage> {
    let messages = bus.queued_messages();
    bus.set_partition(Some(vec![]));
    bus.deliver_all();
    bus.set_partition(None);
    messages
}

async fn give(clients: &mut [HarnessClient], messages: &[TransportMessage]) {
    for client in clients {
        for message in messages {
            client.inject_captured_transport(message.clone());
        }
        for outcome in client.tick().await {
            outcome.unwrap();
        }
    }
}

async fn self_update(client: &mut HarnessClient, bus: &TransportBus) -> Vec<TransportMessage> {
    let pending = client.self_update().await;
    client.confirm(pending).await;
    take(bus)
}

async fn say(client: &mut HarnessClient, bus: &TransportBus, text: &str) -> Vec<TransportMessage> {
    client.send_app(text.as_bytes().to_vec()).await;
    take(bus)
}

/// Alice's commit 1 -> 2 beats Dave's, two members chat or not, and Alice
/// invites a newcomer at 2 -> 3. Then Bob's branch gets one commit and two
/// senders' messages while Erin's gets two commits and none. Everybody
/// receives everything since joining. Returns (name, epoch, messages read
/// afterwards out of one from the newcomer and one from Alice).
async fn settle_late_fork(trunk_votes: bool) -> Vec<(&'static str, u64, usize)> {
    const NAMES: [&str; 6] = ["alice", "bob", "carol", "dave", "erin", "newcomer"];
    let [alice, bob, carol, dave, erin, newcomer] = [0, 1, 2, 3, 4, 5];
    let bus = TransportBus::ordered();
    let mut clients = self_remove_clients(&bus, NAMES);
    let mut packages = Vec::new();
    for client in &mut clients[bob..newcomer] {
        packages.push(client.fresh_key_package().await);
    }
    let (_, pending) = clients[alice]
        .create_group("late-fork", packages, vec![])
        .await;
    clients[alice].confirm(pending).await;
    let welcomes = take(&bus);
    give(&mut clients[bob..newcomer], &welcomes).await;

    let mut first = self_update(&mut clients[dave], &bus).await;
    first.extend(self_update(&mut clients[alice], &bus).await);
    first.extend(self_update(&mut clients[alice], &bus).await);
    give(&mut clients[..newcomer], &first).await;
    if trunk_votes {
        let mut votes = say(&mut clients[bob], &bus, "trunk bob").await;
        votes.extend(say(&mut clients[carol], &bus, "trunk carol").await);
        give(&mut clients[..newcomer], &votes).await;
    }
    let package = clients[newcomer].fresh_key_package().await;
    let pending = clients[alice].invite(vec![package]).await;
    clients[alice].confirm(pending).await;
    let invite = take(&bus);
    give(&mut clients, &invite).await;
    let fork_epoch = clients[alice].epoch();
    assert!(clients.iter().all(|client| client.epoch() == fork_epoch));

    let mut fork = self_update(&mut clients[bob], &bus).await;
    give(&mut clients[carol..=carol], &fork).await;
    fork.extend(say(&mut clients[bob], &bus, "short bob").await);
    fork.extend(say(&mut clients[carol], &bus, "short carol").await);
    fork.extend(self_update(&mut clients[erin], &bus).await);
    fork.extend(self_update(&mut clients[erin], &bus).await);
    give(&mut clients, &fork).await;
    assert!(
        clients
            .iter()
            .all(|client| !client.has_pending_convergence_inputs())
    );

    let mut after = say(&mut clients[newcomer], &bus, "after").await;
    after.extend(say(&mut clients[alice], &bus, "after").await);
    give(&mut clients, &after).await;
    NAMES
        .into_iter()
        .zip(&mut clients)
        .map(|(name, client)| {
            let read = client
                .received_app_payloads()
                .iter()
                .filter(|payload| payload.as_slice() == b"after")
                .count();
            (name, client.epoch().0 - fork_epoch.0, read)
        })
        .collect()
}

#[track_caller]
fn assert_one_readable_group(settled: &[(&str, u64, usize)]) {
    for (name, epochs_after_fork, read) in settled {
        assert_eq!(
            *epochs_after_fork, 1,
            "{name} must settle on the branch with a quorum: {settled:?}"
        );
        let own = usize::from(["alice", "newcomer"].contains(name));
        assert_eq!(*read, 2 - own, "{name} must read the others: {settled:?}");
    }
}

#[tokio::test]
async fn a_newcomer_and_older_members_settle_a_late_fork_alike_after_trunk_votes() {
    assert_one_readable_group(&settle_late_fork(true).await);
}

#[tokio::test]
async fn a_newcomer_and_older_members_settle_a_late_fork_alike_without_trunk_votes() {
    assert_one_readable_group(&settle_late_fork(false).await);
}

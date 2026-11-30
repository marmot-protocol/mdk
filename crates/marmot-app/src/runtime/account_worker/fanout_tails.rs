//! Detached secondary-relay completion tasks for frozen `OutboundFanout`s.
//!
//! Mirrors `welcome_runs.rs` for quorum-met group commits and application
//! messages: once quorum is met on a fast relay, remaining in-flight secondary
//! relay sends run beside the account worker's writer so their sockets stay
//! open and late ACKs reconcile without a 30-second retry or spurious
//! `publish_acknowledgement_unknown` audit rows.

use futures::StreamExt;
use futures::future::BoxFuture;
use futures::stream::FuturesUnordered;
use marmot_session::{CompletedOutboundFanoutTail, PreparedOutboundFanoutTail};
use tokio::task::{AbortHandle, JoinError};
use tokio::time::{Instant as TokioInstant, sleep_until};

use crate::AppClient;
use cgka_traits::{GroupId, MessageId};

pub(super) struct EndedFanoutTail {
    id: u64,
    message_id: MessageId,
    group_id: Option<GroupId>,
    target_indexes: Vec<usize>,
    run: Result<CompletedOutboundFanoutTail, JoinError>,
}

#[derive(Default)]
pub(super) struct FanoutTailRuns {
    running: FuturesUnordered<BoxFuture<'static, EndedFanoutTail>>,
    in_flight: Vec<(u64, AbortHandle)>,
    next_id: u64,
}

impl FanoutTailRuns {
    /// Take and spawn any secondary fanout tails prepared on `client` since
    /// the last call. Each tail holds a shutdown wave guard so runtime
    /// shutdown gives late secondary ACKs the L3 grace window; the pre-reply
    /// handoff hold on `client` is released only after per-tail holds exist.
    pub(super) fn adopt(&mut self, client: &mut AppClient) {
        for tail in client.runtime.take_prepared_outbound_fanout_tails() {
            self.spawn(tail, client.count_welcome_wave());
        }
        client.release_pending_fanout_tail_hold();
    }

    fn spawn(
        &mut self,
        tail: PreparedOutboundFanoutTail,
        hold: crate::client::welcome_waves::WelcomeWaveHold,
    ) {
        let id = self.next_id;
        self.next_id += 1;
        let message_id = tail.message_id().clone();
        let group_id = tail.group_id().cloned();
        let target_indexes = tail.target_indexes().to_vec();
        let handle = tokio::spawn(async move {
            let _hold = hold;
            tail.run().await
        });
        let abort = handle.abort_handle();
        self.in_flight.push((id, abort));
        self.running.push(Box::pin(async move {
            let run = handle.await;
            EndedFanoutTail {
                id,
                message_id,
                group_id,
                target_indexes,
                run,
            }
        }));
    }

    pub(super) fn is_running(&self) -> bool {
        !self.running.is_empty()
    }

    pub(super) async fn next(&mut self) -> Option<EndedFanoutTail> {
        self.running.next().await
    }

    /// Reconcile a finished or cancelled secondary tail on `client`.
    pub(super) fn settle(&mut self, client: &mut AppClient, ended: EndedFanoutTail) {
        let EndedFanoutTail {
            id,
            message_id,
            group_id,
            target_indexes,
            run,
        } = ended;
        self.in_flight.retain(|(running, _)| *running != id);
        match run {
            Ok(completed) => client.settle_outbound_fanout_tail(completed),
            Err(_) => {
                client.abandon_outbound_fanout_tail(&message_id, &target_indexes, group_id.as_ref())
            }
        }
    }

    /// Before replacing `client`: cancel every running tail and reconcile or
    /// abandon it on `client` so no task outlives its client generation.
    pub(super) async fn settle_all(&mut self, client: &mut AppClient) {
        self.adopt(client);
        for (_, abort) in &self.in_flight {
            abort.abort();
        }
        while let Some(ended) = self.running.next().await {
            self.settle(client, ended);
        }
        self.in_flight.clear();
    }

    /// On runtime shutdown: settle tails that finish within `deadline` (L3).
    pub(super) async fn settle_until(&mut self, client: &mut AppClient, deadline: TokioInstant) {
        self.adopt(client);
        loop {
            let ended = tokio::select! {
                biased;
                () = sleep_until(deadline) => break,
                ended = self.running.next() => ended,
            };
            let Some(ended) = ended else { break };
            self.settle(client, ended);
        }
    }

    /// On worker stop, unlink, or final teardown: settle already-completed
    /// tails when `client` is still live, and cancel and join the rest.
    pub(super) async fn cancel_and_join(&mut self, mut client: Option<&mut AppClient>) {
        if let Some(client) = client.as_deref_mut() {
            self.adopt(client);
        }
        for (_, abort) in &self.in_flight {
            abort.abort();
        }
        while let Some(ended) = self.running.next().await {
            if let Some(client) = client.as_deref_mut() {
                self.settle(client, ended);
            } else {
                self.in_flight.retain(|(running, _)| *running != ended.id);
            }
        }
        self.in_flight.clear();
    }
}

impl Drop for FanoutTailRuns {
    fn drop(&mut self) {
        for (_, abort) in &self.in_flight {
            abort.abort();
        }
    }
}

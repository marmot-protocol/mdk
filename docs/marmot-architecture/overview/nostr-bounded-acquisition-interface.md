---
title: "Nostr Bounded Acquisition Interface"
created: 2026-09-23
updated: 2026-12-18
tags: [marmot, nostr, recovery, transport]
status: overview
---

# Nostr bounded acquisition interface

This is the contract for bounded finite-REQ reads and the notification-loss watch on the Nostr transport boundary.
Notification-loss and delivery-route types live in `crates/transport-nostr-adapter/src/notification_loss.rs`; the
bounded finite-REQ engine lives in `crates/transport-nostr-adapter/src/finite_req.rs`. Recovery policy, durable
admission and completion stay outside the transport. NIP-77 comparison is a separate SDK client operation; see
[reconciliation progress ownership](../../../crates/transport-nostr-adapter/README.md#reconciliation-progress-ownership).

## Operations

- Bounded one-shot reads (publish read-back in `crates/transport-nostr/src/read_back.rs`, time-sliced sweeps in
  `crates/transport-nostr-adapter/src/sweep/`, and directory reads in `crates/transport-nostr/src/directory.rs`) run
  directly on `FiniteRequests::fetch` with an explicit `FiniteLimits` budget and a request-local
  `tokio_util::sync::CancellationToken`. No account worker, engine or storage borrow needs to survive the network wait.
  Callers check endpoints against `RelaySafetyPolicy` before registering relays or issuing requests.
- `NostrRelayClient::notification_loss` and `notification_loss_for_account` return a `watch` receiver for the
  cumulative loss watermark described under [Loss scope](#loss-scope) (default implementation returns
  `NostrNotificationLossError::Unsupported`).

The production `NostrSdkRelayClient` implements both. `FiniteRequests` sends each endpoint's request under a reserved
subscription id that nostr-sdk never registers, and takes the replies off the connection before the SDK's reader, so
bounded reads never delay live delivery; the caller's task applies the SDK's event checks, the client's admission
policy and its deletions. Only a client built with `NostrSdkRelayClient::from_builder` wires `FiniteRequests`; one
built with `new` returns `None` from `finite_requests()`.

## Bounded finite-REQ reads

Callers declare explicit `FiniteLimits` (`max_items`, `max_event_bytes`, `timeout`) and validate or bound endpoints
before issuing network I/O. For publish read-back (`crates/transport-nostr/src/read_back.rs`), a one-ID REQ carries
`limit` 1 and returns `Found` whenever a verified matching event is received regardless of termination reason;
otherwise `FiniteEnd::Eose` maps to `NotFound` and any non-EOSE end maps to `NoAnswer`. Window discovery belongs to the time-sliced sweep
(`crates/transport-nostr-adapter/src/sweep/`).

These per-request budgets are not total memory or wire-byte bounds. Each endpoint's reply queue is admitted against
the shared process-wide FIFO `QueueBudget` (`DEFAULT_GLOBAL_QUEUE_BYTES = 192 MiB`), reserving its byte budget plus one
maximum-size frame (`5 MiB`) — or, for multi-relay fan-out reads using `FiniteRequests::sharing`, reserving the shared
event-byte budget once per group plus one `5 MiB` frame per active relay. Expiry while waiting for local queue
admission reports `FiniteEnd::Busy` (never a relay timeout), which callers map explicitly (`LocalBusy`,
`DIRECTORY_READ_LOCAL_BUSY`, `DirectoryInspectionError::LocalBusy`, or read-back `NoAnswer`). WebSocket and parser
buffers, temporary serialization, filter and ID input, and event object overhead remain outside the queue reservation;
tightly constrained extensions (such as an iOS NSE) are not separately clamped by `FiniteRequests` and must account for
per-relay `5 MiB` frame room plus non-queue allocations in their caller limits. Callers bound concurrency and admission
work separately. See [nostr-consumer-inventory.md](./nostr-consumer-inventory.md) for the full consumer map and host
synthetic release-build measurements.

## Outcomes & cancellation

`FiniteRequests::fetch` returns a typed `FiniteEnd` and stats per endpoint (`Eose`, `ItemLimit`, `ByteLimit`,
`Cancelled`, `TimedOut`, `Disconnected`, `InvalidMessage`, `SetupFailed`, `Busy`, `Closed(reason)`). Only `Eose`
reports that the endpoint completed the request without hitting a budget or failure. Endpoint failure never discards
useful events from the same or another endpoint.

EOSE and request completion prove neither historical coverage nor durable admission, decryption or engine readiness.
The recovery owner checks its own fences after worker admission; transport evidence alone cannot complete an
obligation.

Cancellation via the request-local `CancellationToken` (or a dropped future) closes only that request's reserved
subscriptions without removing unrelated live interests.

## Loss scope

The loss watch carries a cumulative skipped-notification watermark for the relay-client lifetime, including
replacement receivers. A replacement advances `receiver_generation` but never resets the count, so coalesced watch
updates cannot erase a gap. The scope is fixed and explicit: `SharedReceiver` or `AccountReceiver { account_id }`.

The production SDK gives each account its own receiver and `AccountReceiver` watermark. Its multi-account root returns
`NostrNotificationLossError::Unsupported` from `notification_loss`, because one coalescing watch cannot carry
independent account watermarks. `notification_loss_for_account` returns that account's watch or rejects an
unregistered account.

Each account context also records the `since` of every REQ it issues, before the REQ goes out. A closed REQ keeps
counting for the rest of the context's life. Routing is by content, so its buffered or in-flight notifications can
still arrive, and nothing bounds when. `notification_loss_floor` (on the root, `notification_loss_floor_for_account`)
returns the lowest of these as a `NostrNotificationLossFloor`: no event whose notification a lag loses at that moment
is older. An unfloored REQ, no REQ at all, or a shared receiver reads as `Unbounded`. The floor only falls over the
context's life, so reading it at the lag gives the tightest bound.

A lag can also lose end-of-stored-events. `reissue_subscription` recovers them on the relays that never answered a live
REQ. When the SDK recorded EOSE for the REQ's current send (`Relay::subscription_received_eose`), the lag lost only the
notification, and the relay is reported complete with no traffic. Otherwise the client queues the REQ's CLOSE and the
REQ again, unchanged and under its own id, in one all-or-nothing `Relay::batch_msg`, so no relay sees the id repeated
while it is live there and the SDK's reconnect registry keeps the REQ. It never waits: a relay that is not connected
or has no room for both frames gets nothing, keeps the old REQ live, and is repaired again later. The account context
records the REQ again first, with the `since` it was issued with, and never reopens a closed REQ, so the re-issue
leaves the floor where it was. `subscription_eose_received` reads the same record without sending anything; the
adapter uses it on relays it already re-issued a REQ to, which never get the REQ a second time.

The recovery consumer subscribes for each activated account and never infers a group from a receiver gap. The backend
must update the watch without waiting for room in the event-delivery queue, so loss stays observable when event
delivery is saturated.

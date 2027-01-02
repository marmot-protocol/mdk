# transport-nostr-adapter

Concrete Nostr transport adapter for Marmot CGKA transport messages. It implements `cgka_traits::TransportAdapter`
for Nostr-shaped relay traffic: account-aware routing, subscriptions, and publishing. The default core is relay-client
agnostic; the optional `sdk` feature adds a `nostr-sdk` backed `NostrSdkRelayClient`.

## What this crate does

- Activates account inbox subscriptions and group subscriptions, refreshes group subscriptions for an active account,
  and removes stale group subscriptions when an active account's group set changes. Group routes go out batched, up
  to `GROUP_BATCH_ROUTES` (50) per REQ, so a 1,000-group account holds about 21 REQs per relay. A group sync
  re-sends only the batches of the relay sets and floors its change touches, and each of those commits on its own:
  a relay set whose REQ fails keeps its live batches, and the next sync tries it again.
- Keeps activation and group sync going when a relay is unreachable. The `sdk` client holds that relay's REQ and
  sends it when the relay reconnects; a subscription fails only when no relay took it or owes it. The adapter
  metrics count full, degraded and failed activations and syncs, and opt-in telemetry exports them device-wide as
  `relay_account_activations_*` and `relay_group_syncs_*`.
- Converts relay-delivered `NostrTransportEvent` values into account-scoped `TransportDelivery` values.
- Routes kind `445` group messages by endpoint + transport group id.
- Routes signed kind `1059` giftwraps through the account-inbox plane.
- Publishes already-wrapped `TransportMessage`s to target endpoints and returns endpoint-level publish reports.
- Builds and publishes Marmot kind `30443` KeyPackage events through the same relay-client boundary when supplied with
  the MIP-00 metadata.
- Gift-wraps device-pairing messages from `marmot-pairing` to the account's own key and reads them back (`pairing`).
- Builds NIP-65 kind `10002` and Marmot inbox kind `10050` account relay-list events. KeyPackages are published to the
  NIP-65 relays; there is no dedicated KeyPackage relay list.
- Exposes adapter-local lifecycle metrics for diagnostics.
- With the `sdk` feature, plans `nostr-sdk` filters/subscription ids, signs unsigned group events with the configured
  SDK signer, publishes to specific relays, forwards SDK notifications into adapter deliveries, and exposes a redacted
  aggregate relay-health snapshot.

## What this crate does not do

- No MLS peeling; that remains in `transport-nostr-peeler`.
- No CGKA convergence; that remains in `cgka-engine`.
- No account key custody. The `sdk` client uses the signer already configured on the supplied `nostr-sdk::Client`.
- No duplicate reconnect/backoff loop. The optional `nostr-sdk` client relies on SDK `RelayOptions` for reconnect, retry
  interval adjustment, jitter, relay sleep/ban/terminate behavior, and connection stats.
- No full production relay-plane orchestration. Relay auth, relay scoring, full KeyPackage metadata derivation, and
  per-platform lifecycle wiring still need hardening. Runtime-level endpoint safety, bounded subscription replay, group
  fanout, and redacted aggregate relay health live in `marmot-app`'s relay plane.

## Boundary shape

Inbound:

```text
relay client -> NostrRelayEvent -> NostrTransportAdapter -> TransportDelivery
```

Outbound:

```text
TransportPublishRequest -> NostrTransportAdapter -> NostrRelayClient
```

`NostrRelayClient` is intentionally small so tests can use an in-memory client and production can use
`NostrSdkRelayClient` behind the `sdk` feature.

`NostrSdkRelayClient::relay_liveness()` reads the account-local physical pool without network I/O or monitor
attachment. READ, WRITE-only, and manually connected sockets all appear. Liveness observation neither adds a
receive source nor retains a socket; WRITE-only sockets stay outside the transport receive feed.
Its `RelayLiveness` rows expose `Unknown`, `Connecting`, `Connected`, or `Offline`, independently of message traffic.
The caller adds configured endpoints with no observed session as `Unknown`. Closed-session attempt and error
metadata survives only for configured URLs. Subscribe to `liveness_changes()` before
reading: its monotonic generation coalesces changes, rather than retaining every transition. A multi-account root's
watch also wakes for child relay changes, account registration, and account removal.

Clients built with `from_builder` record `last_attempt_unix` when the transport starts connecting and retain the
SDK error category in `last_error` on connection failure. Raw error text is never retained. A new attempt clears the
previous error. The SDK's outer connect timeout exposes no error to the transport hook. Opaque clients passed to
`new` cannot measure exact attempt times or retain connection errors; those fields remain absent. Attempts before
monitor attachment also have no timestamp. Relay URLs and errors are local presentation data, not logs or telemetry.

Keep configured membership current with `sync_liveness_config(endpoints)`, including when no UI observes liveness.
This call dials nothing. Removing a configured endpoint releases only its manual connection ownership and closed
session metadata; subscriptions, retained history connections, and active publication leases keep their ownership.

After the relay plane's safety check, `reconnect_relay(endpoint)` restarts the existing relay object without
changing its capabilities or owners. A configured endpoint absent from the pool gets a manual connection with
`RelayCapabilities::NONE`: it inherits no REQs and does not enter the receive frontier. Subscription, history, or
publication actors add their own capabilities and ownership when they use it. Once only the manual owner remains,
capabilities return to `NONE`, so the socket stays outside aggregate health. Reconnect returns the next observed
attempt's current status, including `Connecting`, within five seconds. It does not claim subscription readiness or
run a retry loop.

Public DTO ingress verifies the event signature and id/content binding before delivery, including reconciliation
and acquired replay pages. SDK notifications carry event ids authenticated by the pinned SDK. Its verification
cache is keyed by id, so later copies may contain altered bytes: a buffered copy reuses only the held body's
trusted routing and timestamp, while an uncached copy must match the authenticated event hash before replay
accounting. Admission also enforces the exact Marmot tag shape. Group peeling checks payload identity and
routing without repeating Schnorr verification.

`observe_relay_event` accepts an authenticated event id, endpoint, subscription id and timestamp. It records
every relay's timing and stored-page slot without building or serializing an ingest DTO. While a replay body
is buffered, additional relay copies reuse its trusted routing and timestamp metadata and add independent
source claims. Released live duplicates also skip conversion. A historical refetch whose body is no longer
held is admitted again through the original REQ gates rather than suppressed by SDK seen-state.

The SDK client retains idle WRITE-only publication connections for up to 10 minutes.
Finite read-back on the same client adds READ capability to a retained connection
before issuing its request. The promoted connection keeps WRITE capability and is no
longer eligible for idle publication eviction; finite request subscriptions still close when
the request finishes or is cancelled. Both publication paths preserve typed SDK
acknowledgements, including the distinction between affirmative and duplicate ACKs.

Subscription-created connections close when their last subscription ends. An active
publication keeps a shared connection open until its lease ends. Externally supplied
connections and connections promoted for finite reads keep their existing
pool lifetime. Subscription-owned connections do not consume the idle WRITE-only
publication allowance, either while subscribed or while awaiting removal. Missing
subscription connections do not prevent other idle sockets from expiring.

Replacement activation passes its planned subscriptions to
`unsubscribe_account(account_id, replacements)` before closing old REQs. Their
ownership keeps unchanged sockets and connection epochs alive; final teardown
passes an empty slice. Pending replacements remain reachable by account cleanup
if setup is cancelled. Removed sockets also lose their notification monitors and
frontier entries; re-adding a relay receives a fresh process-monotonic connection
epoch. Notification-reader startup shares the relay lifecycle lock with eviction,
so a stale pool snapshot cannot reattach a removed monitor.

The app-runtime layer projects group subscriptions and group-message publish targets from
`marmot.transport.nostr.routing.v1` and applies relay endpoint parsing/deduplication before subscription or publish.
KeyPackage publish targets come from the user's kind `10002` NIP-65 relay list, and directory/profile discovery is
coalesced in the shared runtime relay plane. Kind `30443` is the Marmot KeyPackage event kind, not a deprecated NIP-104
key package kind.

## Privacy-safe diagnostics

Tracing and metrics are aggregate-only: counts, status buckets, method names, and success/failure totals. They never
include relay URLs, account ids, group ids, message ids, subscription ids, pubkeys, plaintext, ciphertext, or
payload-derived values. Tracing uses explicit `target` and `method` fields such as
`transport_nostr_adapter::adapter` / `publish`.

`NostrTransportAdapter::publish_event_with_client` wraps the complete publication future.
Direct and account-adapter sends share these counters. Endpoint fanout and authentication retries
remain one logical attempt; dropping an in-flight publication records one cancellation.
Account, endpoint-safety, and envelope validation stay outside this accounting boundary.

## Ordered subscription replay

`account_subscription_input` reports whether the current replies ended and passed native placement. A full reply
can settle a wait or let an unchanged activation reuse its REQs while older history remains owed.
`account_subscription_eose` keeps the complete-original-query meaning: a full reply never certifies history or
authorizes a cursor. Loss, placement and cursor guards remain
independent of input readiness.

Initial activation, group-subscription sync, and recovery maintenance stage group deliveries through stored
replay, then release each group's batch in `(created_at, event id)` order. Live
arrivals during release queue behind that batch. Each REQ/relay/route owns its historical claims and admission
state. A shared ciphertext body is retained once per destination group; failure or retirement removes only
that source's claims. A fulfilled predecessor keeps its held range during handoff. Groups use a common ordering
across overlapping REQs. A relay that sends `RELAY_REPLAY_PAGE_LIMIT` (500) or more stored events may have
clamped its reply: that input is admitted but never complete, and the account's recovery runner owes the rest.
The adapter fetches no history of its own.

An initial replay gets a 30-second waiting interval (`REPLAY_WAIT_LIMIT`), reconciled with its first observed
connection boundary; peer-release waits and delivery draining do not spend it.
Arriving events and repeated loss do not extend an active lease. An empty expired group stream becomes dormant; a
first or newer connection can reopen waiting. Late history without that restart is discarded with its original
loss floor, not certified by wire EOSE. Lost partial history also stays incomplete. A silent or terminally
refused peer cannot freeze available history indefinitely. Fresh requests have fresh ownership. This does not
establish ordering across unavailable relay history. Every replacement REQ establishes its own boundary, even
for an equivalent or narrower repack. Each valid waiting peer fences group payload release until EOSE or its
finite lease settles; another peer's EOSE is not permission to release ciphertext early. Group delivery uses verified raw SDK
copies, so SDK duplicate suppression cannot consume the only copy of ciphertext discarded by a cancelled
attempt. Retired subscription copies cannot bypass admission.

An empty waiting endpoint does not create notification loss. Discarded ciphertext retains its original floor.

Each registered account has two relay sessions. Its own signs NIP-42 AUTH with the account key and carries the inbox;
the other carries all group reads and answers each challenge with a key made for it, so no relay sees group traffic
on a connection that the account key authenticated. Groups share the second session's connections. A relay that is
both an inbox and a group relay therefore has two connections from the account, however many groups it serves.

Transport receivers use each relay's ordered SDK notifications, including connection and receiver-loss
boundaries. Every queued payload carries reader/connection epochs. A warm reconnect resets admission before
the SDK restores the same REQ IDs; old queued EOSE cannot satisfy the new generation. Authentication alone
does not change the connection epoch. Receiver loss abandons the source's open streams without adapter IO: they
stay incomplete, and the recovery runner owes the window. An incomplete reply counts as settled in
the account's `AccountSubscriptionInput`, so a drain stops waiting for it, but never as complete. A single group's
input does not count it. Only transport-owned REQ payloads enter
this frontier; finite-request replies stay with their request-local collectors. Direct SDK subscribers and the
directory client keep their independent Client streams.

The recovery runner keeps unresolved windows as coverage-ledger debt. Borrowed
`ReplayAdmissionStatus` source views describe issued requests and current-epoch admission without allocating.
Source membership, query windows and ordered epochs change its generation; ACKs do not.
The generation remains distinct across account activation replacement.

Group messages leave the adapter in one way: through the account's `ReplayIngress`. That covers stored history,
post-EOSE and untracked live tails, and the local fanout of a publication. `receive()` hands out inbox messages only.
The app opens the ingress before activation and gives it the durable group spill rows as retained input.
Each complete group range moves into a `ReplayBatch`. The owner
borrows the oldest frame through ordinary ingest and acknowledges it afterwards. Cancellation before ACK
returns that frame and its suffix without copying ciphertext. A leased group holds its newer arrivals;
other ready groups take turns. Retained spill input joins remote replay before any of that range decrypts,
even when the current relay no longer holds those local copies.
New source metadata, a restart or distinct historical input revokes an unstarted loan: `delivery()` returns `None`, and dropping the
batch returns its suffix for merging after the new range completes. `take_batch(Some(group))` distinguishes
that pending boundary from empty input. Same-account repacks preserve held live bodies. Ingest that already
committed still ACKs its frame: revoking a loan cannot undo durable MLS progress. Spill settlement must succeed
before its corresponding native ACK.
Local fanout neither records relay history nor settles an outstanding source boundary.

The adapter starts no recovery IO of its own. Live REQs and the SDK registry stay unchanged; nothing restores a
terminally refused REQ with a private fetch. SDK EOSE flags cannot bypass queued history.

A per-account supervisor owns delivery draining independently of notification workers. Ready-channel placement
commits synchronously under the admission lock. Cancelling a notification worker cannot strand an accepted
delivery. The account's recovery runner alone decides retry, completion and retirement; the adapter and relay
plane have no quiet-period recovery scheduler.
Account retirement cancels accepted work and reports only ciphertext actually discarded.

Each account's pending ciphertext, including retained supplements, leased native batches, inbox and
ready-delivery backpressure, is bounded by
`REPLAY_BUFFER_MAX_ITEMS` (32,000 copies, 64 times the 500-event page limit) and
`REPLAY_BUFFER_MAX_BYTES` (32 MiB of payload). Native leases stay charged until ACK. The inbox messages on their
way into the delivery queue can hold as much again. Each native ACK frees
its frame's allowance for subsequent input. A separate 32,000-ID released-event window suppresses repeated
live copies, not historical refetches.
Delivery metadata, router-placement pins and the SDK notification queue are outside the payload cap; it does
not bound RSS or wire bytes. Overflow, receiver loss, deadline expiry and cancellation discard the affected
owner's partial history and report its floor when ciphertext was discarded; they never certify it or release
its newer suffix. Failure of one transport tag discards the source's whole affected MLS-group unit,
not a newer suffix from another tag of that group. Healthy peer claims and independent groups survive.

`dispatch_sdk_replay` is the SDK entry point; its private payload dispatcher cannot bypass generation checks.
`take_replay_status` transfers retained loss to the consumer's existing recovery fence and holds a read guard
through its synchronous cursor seal. Drop the status before awaiting again. `replay_loss_notified` wakes the
router without consuming evidence. Loss survives replacement until imported. Buffered and releasing ciphertext
holds the cursor, but a dead relay alone does not: all-relay EOSE is a separate certificate. A history copy a
replacement's REQ asks for again is owed instead of lost, and holds the cursor the same way, until the replacement
delivers it; if the replacement stops replaying that range first, or is itself replaced, the original loss is charged.
For an inbox message, the router calls `ack_replay_delivery` only after installing its queue/spill pin or recording
loss, closing the adapter-to-router gap. The account owner persists limited native admission only after pending bytes and
nondurable spill handoffs are clear, including every native batch ACK. A source whose range is already
queued to the owner needs no additional acquisition while those bytes drain. Limited native admission never
certifies exhaustive history or acknowledges queue/notification loss. Its cached permission must match the
guarded source generation at cursor seal.
A pending owner observation does not authorize the cursor, but already-acquired bytes need no new IO.
The owner drops borrowed source observations before SQLite writes and rechecks their generation at seal.
Unservable original windows park visibly without loss charges; terminal group retirement
removes only obsolete native scope debt. Durable native ACKs can advance the cursor through the existing live
promotion path once current sources drain. Save failures keep the target pending; replayed durable receipts
can restore it after reopen without duplicate plaintext notifications.

Timestamp sorting leaves the existing 100-generation sender-ratchet tolerance unchanged: more than 100
messages from one sender in the same second can still exceed it because event-id order is not
sender-generation order; backdated events can also disagree with sender generations. Trusted cursor floors
retain their configured rewind. With no durable cursor, the app
requests full retained history instead of substituting the recent live tail, including when the relay refuses
NIP-77. Recovery maintenance also pages from its Welcome-anchored floor. Cursor checkpoints retain their
previous floor while replay is staged, leased to the owner or not yet placed by the delivery router.
An unfloored plane query, including one caused by an untrusted future cursor or explicit full-history policy,
stays unfloored; the app does not replace it with a recent-tail fallback.
Ordinary comparison acquisition is unchanged.

## Raw page evidence

Finite requests (`FiniteRequests::fetch`) bypass the SDK's reader and notification queue; a client built with
`NostrSdkRelayClient::new` has no finite-request runner (`finite_requests()` returns `None`). Each reply reports
`raw_items` before any check: shape, signature, filter, admission policy, deletions, and duplicates.
A short validated event list does not establish a short relay page, and neither the raw count nor
end of stored events certifies durable history coverage.
The byte allowance counts validated serialized event JSON, not rejected wire bytes or process memory.

## Time-sliced sweep

`sweep::run_sweep` walks one group route on one relay forward through a `created_at` range, one slice REQ at a time
(`since = cursor`, `until = cursor + Δ`, one filter, closed at EOSE). A reply proven complete is handed to the
caller's sink oldest first and the cursor advances through the caller's store, so a cancelled or cut call resumes
where it stopped and never fetches a covered slice again. A full reply halves Δ, a nearly empty one doubles it, and
a full one-second slice is fetched through NIP-77. Completeness comes from counting: a reply below the
relay's NIP-11 `max_limit` (strfry 500, wok's marmot preset 5,000), or, with no published cap, a reply below the
largest full reply the relay sent. When no current or saved NIP-11 document is available and the count
cannot prove one second complete, the sweep tries NIP-77 for that second. It covers the second only after
reconciliation completes and every listed event is fetched. A document that omits NIP-77 keeps the sweep on
count-based proofs. With no document, the relay's own answer can also say it cannot prove the second: a
NEG-ERR before any NIP-77 reply, a NOTICE the SDK reads as "negentropy not supported" (`bad msg` with
`unknown cmd`, `negentropy` or `NEG-`), or more ids for the second than one exchange lists. That second is
unproven, as under a document that omits NIP-77 (mdk#3264): a relay with no document that cannot take NIP-77
messages can never prove it, so holding newer live messages behind it buys nothing. An `auth-required:` or `error:`
refusal, silence, a connection that ends before the relay answers the comparison, or a failure other than a lost
connection after the relay began reconciling leaves the second inconclusive. A connection lost after the relay
answered, or to this client's own shutdown, reads as an unreachable relay. So does one that was gone before the
comparison began, as after the wait for a rate limit: that relay refused nothing. All of that is about the comparison.
The fetch of the listed ids that follows is an ordinary REQ: silence or a lost connection there always reads as
unreachable. That count is proof only for kinds everyone may read, as kind 445 is: strfry spends its cap on events
it withholds. `rate-limited:` refusals are waited out; unreachable relays and refusals are reported apart from
"answered, nothing new". Each call reports its covered slices (with their proof)
and one outcome for the caller's backoff. Fullness uses the raw received count before SDK validation: a raw page of
500 with one invalid signature still counts as full even though only 499 events survive. The wire sweep regression
keeps all 1,200 valid historical events exact and oldest first across that boundary. `SdkSweepRelay` (`sdk` feature) runs it over a relay already in a
`NostrSdkRelayClient`'s pool. The sweep reads NIP-67 hints from nostr-sdk's typed EOSE, and
`more` splits a slice. No hint proves one: `finish` is ignored, since a misread
`finish` would skip history. The sweep's requests go through the client's
finite requests, which only a client built with `from_builder` has: over a client from `NostrSdkRelayClient::new`
every slice reads as unreachable. A call cut by its deadline or cancellation ends the request in flight between
frames and still reports every event frame the relay sent it, read or not, so a caller's byte budget sees the cut
reply too. The recovery runner schedules it for the ranges an account owes.

A slow connection is not a silent relay (mdk#5118). The request timeout bounds each wait for the relay, and every
event restarts it, up to half as long again for the whole request. A reply that still ran out of time, or that filled
its page slowly, is partial: its events are handed over, it proves nothing, and the stored slice width narrows to
about half of what one wait carried, so the next call asks for less, after a restart too. The call ends
`PartialReply`, not as an unreachable relay. When the call's own deadline or cancellation cut the request after a whole
wait, its events are kept and the width narrows in the same way, and the call ends as `DeadlineReached` or `Cancelled`.
The relay usually has the rest of a cut reply queued already, so the next
request waits for it to pass, up to one timeout, and asks for no more events than the last one delivered until such a
page comes quickly again. A relay that
sends no event still times out after one request timeout. That starts once the request has its place in the client's
queue budget, so the client's other requests do not use up its relay's time.

## NIP-77 comparison

`compare::run_comparison` compares one route's range on one relay with the ids the caller already holds there, a
window at a time from the oldest end, and fetches each window's difference by id (at most 500 ids per REQ, fewer
under the relay's cap). A window whose relay set reaches the 16,384-item limit may hide more, so it halves. A window
is certified once every id the relay named is fetched; a call cut by its deadline, its event or byte budget, a
withheld id or a refusal hands over what it fetched uncertified, so its caller holds those events and the next call
resumes without fetching them again. A fetch by id that ran out of time while events were arriving does the same and
reports a narrower `next_width` for the next call to start at, and so does one the call cut after a whole wait. A cut
fetch is interrupted as a sweep's request is, so what it read is reported.
`SdkSweepRelay` implements the relay side. Wrapper clones of one SDK pool share eight NIP-77 comparison permits per
canonical relay (`SDK_NEG_CONCURRENT_SESSIONS`), and watch for strfry's session-less `ERROR: too many concurrent NEG
requests` NOTICE so cap refusals surface as rate limits rather than generic timeouts. A relay that is not connected is
not asked, and a connection that ends during a comparison ends it at once: both read as disconnected, never as timed
out (mdk#4966). A caller that may start before the socket opens first awaits `CompareRelay::while_connecting`. The
request timeout bounds the wait for each reply, and `SdkSweepRelay::comparison_timeout` (half as long again) the whole
exchange, so a slow comparison that keeps answering can finish and one that never converges is still cut. Other traffic
on the connection can restart the wait for one reply, but never move that whole deadline. A drop while the call waits
for a permit is noticed when that wait ends. A cap NOTICE that came before the connection ended still reads as a rate
limit. A sweep's comparison for a saturated second gets one request timeout in all, since it shares the sweep's
deadline. Each request for the ids it listed then has a request timeout of its own. The recovery runner (#2660) uses
the comparison for owed ranges where the account already holds events, and for its periodic re-checks of covered
history.

## Run tests

```sh
cargo test -p transport-nostr-adapter
cargo test -p transport-nostr-adapter --features sdk
```

See [`AGENTS.md`](AGENTS.md) for the file map, routing invariants, and telemetry rules.

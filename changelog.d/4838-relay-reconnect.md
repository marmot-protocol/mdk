### Fixed

- `transport-nostr-adapter`: Lifetime failed-dial counts in `nostr-sdk` left later reconnects waiting up to 60 seconds
  after a long outage, while relays that closed right after connecting were redialed every 5 seconds. Reconnect delays
  now count dials since the last connection that held for 60 seconds, starting at 5 seconds, growing by 5 after every
  second dial, capped at 60 seconds, with up to 3 seconds of jitter. A new `Redial` in the relay notification monitor
  dials or cancels `nostr-sdk`'s dial only when the two intervals differ. New subscriptions and read-backs of sent
  events leave a relay with a scheduled dial alone. When the monitor falls behind and loses notices, it reads the
  relay's current status, so a missed drop does not leave the next reconnect on `nostr-sdk`'s schedule. `Redial` also
  schedules the next reconnect at the usual interval when a subscribed relay goes from dialing to `Idle` with no dial
  scheduled, so a failed one-time publish dial no longer leaves subscriptions receiving nothing. A connected relay that
  a caller disconnects on purpose stays closed until something connects it, unless the monitor loses notices and finds
  it `Idle`. Without those notices, the monitor cannot tell a deliberate disconnect from a failed dial, so it schedules
  a reconnect. When a subscription returns to a relay, the count starts again; if the relay is already waiting on
  `nostr-sdk`'s own reconnect interval, even the first dial uses the restarted count (at most about 8 seconds). Relay
  health counts a relay that waits for its next dial as disconnected, as before. (mdk#4838)
- `transport-nostr-adapter`: An unanswered send closes that relay's connection, which previously left a relay with
  subscriptions closed until the next send. The adapter now reconnects it immediately, but only while the relay still
  has the connection that carried the send; a relay whose connection already dropped keeps its scheduled reconnect.
  After any other failed send, such as one that finds the relay's outbound queue full, a relay with subscriptions keeps
  its connection. (mdk#4837)

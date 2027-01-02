### Breaking changes

- `transport-nostr-adapter`: `NostrRelayClient::relay_connection` takes the `TransportDeliveryPlane` whose connection is
  asked for, and `CompareRelay::while_connecting` the `SweepRoute` to be compared, because an account reads its inbox
  and its groups over two connections. `NostrSdkNotification` gains `AuthenticationFailed`. Rust code that implements
  or calls these methods, or matches every notification, must be updated.
- `transport-nostr-adapter`: a `NostrSdkRelayClient` bound to an account signer refuses to publish or read group
  traffic, because it signs AUTH with the account key. Use `register_account`, which keeps a second session for it.
- `transport-nostr-adapter`: `NostrSdkRelayClient::notifications` on an account's client carries its inbox session only;
  `sessions` lists both, each with notifications of its own. `dispatch_sdk_replay`, `observe_replay_epoch`,
  `observe_replay_boundary` and `observe_replay_disconnect` take a `RelaySession`, which names the account and the plane.

### Fixed

- Group messages are no longer read over a relay connection that signed in with the account's key. A relay used for both an account's inbox and its groups could link the two; group reads now have their own connection, which signs in with a one-time key when a relay asks for it. A relay used for both gets one more connection from the account, however many groups use it. A relay that serves a group only to known accounts is now unavailable for that group's reads, and the group's other relays keep working.

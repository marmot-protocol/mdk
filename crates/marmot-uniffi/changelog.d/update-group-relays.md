### Added

- `Marmot.probe_relays(account_ref, relays)` probes candidate relays (safety policy, then one bounded read and a NIP-11 fetch each) and returns `RelayProbeFfi` rows with `Reachable`, `Restricted`, `Unreachable` or `Refused`, plus the `auth_required`, `payment_required` and `restricted_writes` flags the relay advertises (`#1369`).
- `Marmot.update_group_relays(account_ref, group_id_hex, relays)` replaces a group's routing relays (admin only, one commit, Nostr group id kept) (`#1369`).
- `CreateGroupOptionsFfi` and `DirectConversationOptionsFfi` gain `relays: Option<Vec<String>>` (default `None`) for a new group's initial routing relays (`#1369`).

### Breaking changes

- `MarmotKitError` gains `InvalidGroupRelays { details }`, returned for a refused group relay list instead of `Runtime`; update exhaustive error handling (`#1369`).

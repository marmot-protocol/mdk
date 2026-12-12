### Added

- `MarmotAppRuntime::probe_relays` returns a `RelayProbe` per candidate relay after a safety check, one bounded read and a NIP-11 fetch. A relay whose document advertises `auth_required`, `payment_required` or `restricted_writes` is `Restricted`, with the flags in `RelayProbe::write_limits` (`RelayWriteLimits`), since group events signed by one-time keys would likely be refused there (`#1369`).
- `MarmotAppRuntime::update_group_relays` and `AppClient::update_group_relays` replace a group's Nostr routing relays through one admin-authorized commit that keeps the Nostr group id. The whole list is checked against the relay safety policy and refused with `AppError::InvalidNostrRouting` when it is empty, over 16 relays, unchanged, or holds an unsafe entry; the previous route stays subscribed for the retention window (`#1369`).
- `DirectConversationOptions` gains `relays`, the initial routing relays for a newly created direct conversation; `None` keeps the app configuration (`#1369`).

### Breaking changes

- `DirectConversationOptions` is no longer `Copy`; full struct literals must set `relays` or use `..Default::default()` (`#1369`).

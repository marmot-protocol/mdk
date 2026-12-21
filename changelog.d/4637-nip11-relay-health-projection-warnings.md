### Breaking changes

- Added `capabilities: RelayCapabilitiesSummary` (with `RelayNip11Status`: `Unknown`, `Available`, `Unavailable`, `Malformed`) to `RelayHealthRow`, and appended three `RelayWarningKind` variants (`RelayEventLimitTooSmall`, `InboxRelayRestrictsSenders`, `RelayRequiresHighPow`) (`#4637`).

### Added

- Projected cached NIP-11 relay capabilities, deployment `relay_event_limits` overrides, and runtime-learned `TooLarge` / `pow:` bounds onto `AccountRelayHealth` rows without network I/O, keeping capability transitions in `AccountRelayHealth::announced()` so `RelayHealthChanged` fires cleanly without flapping (`#4637`).
- Added NIP-11 warnings (`RelayEventLimitTooSmall` at `< 128 KiB` `Warning` / `< 512 KiB` `Notice`, `InboxRelayRestrictsSenders` for allowed inbox relays advertising `auth_required` / `payment_required` / `restricted_writes`, and `RelayRequiresHighPow` at `> 22` bits `Warning` / `16..=22` bits `Notice`) with independent per-severity dismissal tracking and auto-resurface on severity escalation (`#4637`).
- Wired bounded, non-blocking background NIP-11 warming (`RelayCapsCache::warm_relays_with_policy`) on account worker startup, relay-list changes, `check_account_relays`, and periodic check cycles, emitting `RelayHealthChanged` when newly warmed capabilities change `announced()` (`#4637`).
- Fed NIP-11 diagnoses (`EventLimitTooSmall`, `RestrictsSenders`, `RequiresHighPow`), `< 512 KiB` and moderate-PoW excess-count trim tie-breaking, and replacement-default capability eligibility checks into `propose_relay_repair` and `apply_relay_repair` revalidation (`#4637`).
- Exposed `RelayCapabilitiesSummary`, `RelayNip11Status`, and the three appended `RelayWarningKind` variants across `marmot-uniffi`, `marmot-c`, and `wn relays health` (`#4637`).

### Breaking changes

- Appended `capabilities: RelayCapabilitiesSummaryFfi` (with `RelayNip11StatusFfi`) to `RelayHealthRowFfi` and appended `RelayEventLimitTooSmall`, `InboxRelayRestrictsSenders`, and `RelayRequiresHighPow` to `RelayWarningKindFfi` (`#4637`).

### Added

- Exposed cached NIP-11 relay capability summaries (`effective_max_event_bytes`, `max_content_length`, `min_pow_difficulty`, `auth_required`, `payment_required`, `restricted_writes`, `supports_negentropy`, sanitized `name`/`software`/`version`) and NIP-11 warnings through `account_relay_health`, backed by bounded background NIP-11 warming and integrated into `propose_relay_repair` / `apply_relay_repair` (`#4637`).

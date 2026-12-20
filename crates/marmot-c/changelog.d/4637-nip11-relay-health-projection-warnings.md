### Breaking changes

- Appended inline `capabilities` (`MarmotRelayCapabilitiesSummary`, with `MarmotRelayNip11Status`) to `MarmotRelayHealthRow` (freed deeply by `marmot_account_relay_health_free`) and appended `MARMOT_RELAY_WARNING_KIND_RELAY_EVENT_LIMIT_TOO_SMALL`, `MARMOT_RELAY_WARNING_KIND_INBOX_RELAY_RESTRICTS_SENDERS`, and `MARMOT_RELAY_WARNING_KIND_RELAY_REQUIRES_HIGH_POW` to `MarmotRelayWarningKind`; regenerate `marmot.h` and pair matching headers and libraries (`#4637`).

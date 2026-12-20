### Breaking changes

- Appended persisted reachability fields (`last_healthy_unix`, `unhealthy_since_unix`, `consecutive_failures`) to `RelayHealthRowFfi`, warning metrics and dismissal state (`observed_value`, `recommended_value`, `dismissed`, `affected_relays_fingerprint`, `dismissed_until_unix`) to `AccountRelayWarningFfi`, `active_highest_severity` to `AccountRelayHealthFfi`, `RelayWarningNotDismissible` to `MarmotKitError`, three variants (`RemoveNip65Relay`, `TrimInboxRelays`, `TrimRelays`) to `RelayRepairActionFfi`, and six variants (`TooManyInboxRelays`, `TooManyRelays`, `InboxRelayUnreachable`, `AllInboxRelaysUnreachable`, `Nip65RelayUnreachable`, `Nip65RelaysNotAllowed`) to `RelayWarningKindFfi` (`#4637`). Regenerate Swift/Kotlin bindings and pair them with the matching native library.

### Added

- Exported `Marmot::dismiss_relay_warning` (taking `kind` and `affected_relays_fingerprint`, rejecting `Critical` warnings with `RelayWarningNotDismissible`) and `Marmot::clear_dismissed_relay_warnings` for MDK-owned 14-day warning snooze with auto-clear on escalation, relay-set change, or expiry (`#4637`).

### Breaking changes

- Expanded `AccountRelayHealth`, `RelayHealthRow`, `AccountRelayWarning`, `RelayWarningKind`, `RelayRepairAction`, and `AppError` with persisted reachability fields (`last_healthy_unix`, `unhealthy_since_unix`, `consecutive_failures`), flat optional warning metrics (`observed_value`, `recommended_value`), dismissal fields (`dismissed`, `affected_relays_fingerprint`, `dismissed_until_unix`, `active_highest_severity`), `AppError::RelayWarningNotDismissible`, three repair actions (`RemoveNip65Relay`, `TrimInboxRelays`, `TrimRelays`), and six warning kinds (`TooManyInboxRelays`, `TooManyRelays`, `InboxRelayUnreachable`, `AllInboxRelaysUnreachable`, `Nip65RelayUnreachable`, `Nip65RelaysNotAllowed`) (`#4637`).

### Added

- Persisted per-account relay health observations (`relay_health_observations`, keyed by `(relay_url, probe_kind)`, pruned when relays leave known lists) and warning dismissals (`relay_warning_dismissals`) in `app-cache.sqlite3` (migration 7) to support >= 12-hour unreachability hysteresis and 14-day snooze across restarts (`#4637`).
- Extended relay checks with bounded unauthenticated kind-10002 NIP-65 reachability probes, independent online corroboration for complete outages, and bounded periodic 6-hour reachability checks (unauthenticated for external signers so NIP-46/Amber signers are never prompted in the background) (`#4637`).
- Added `MarmotAppRuntime::dismiss_relay_warning` (keyed by warning kind and `affected_relays_fingerprint`, rejecting `Critical` warnings) and `MarmotAppRuntime::clear_dismissed_relay_warnings`, with automatic clearing on severity escalation, affected relay-set changes, or snooze expiry (emitting `RelayHealthChanged` automatically when an active snooze expires) (`#4637`).
- Extended `wn relays health` JSON and plain output with `active_highest_severity`, persisted observation fields, warning metrics, fingerprints, and snoozed-warning annotations (`#4637`).

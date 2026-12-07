### Fixed

- Enabled adaptive reconnect backoff with jitter (`adjust_retry_interval(true)`) on SDK relay connections so persistently unreachable group relays back off up to 60 seconds instead of hammering DNS and TCP connects every 5 seconds, and immediately wake `Disconnected` read relays on `ConnectivityRestored` edges (#4092).
- Preserved `RecoveryRunner` background windows across `Idle` timer wakes, routine non-debt wakes, unrelated `PriorityHints` changes, and sibling relay reconnects (using the ledger un-cover mark for route-scoped loss and released receipts), eliminating infinite rolling-window empty sweep loops on tail-less group routes (#4092).

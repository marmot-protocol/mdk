### Added

- `MarmotAppRuntime::next_retention_sweep_due` tells a host when `sweep_expired_retention` next has work to do: now when a sweep would prune, otherwise the earliest pinned expiry plus the sweep's clock-skew tolerance, or `None` when nothing will expire. Expired rows the sweep defers as unread are left out until they are read, so a host can schedule its background sweep instead of waking on a fixed timer (`#3986`).

### Fixed

- Retry unsettled `ReadState` publishes with exponential backoff (15 s up to 15 min) and bound wall-clock read-state expiries to 15 min so idle account workers recover from transient storage errors and post-suspend expiries without relying on the 15 s maintenance watchdog.
- Wake `HistoryDispatch` immediately when a deferred history delivery becomes Blossom-eligible or backups are enabled during a transfer backoff (without spinning when media permits are full), retry leftover automatic attachment demand after 15 s, and ignore storage-work wakes on frozen-cursor runtimes.

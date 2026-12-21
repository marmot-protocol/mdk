### Fixed

- Replace the fixed 1,000 ms `ReadStateNotReady` retry sleep during `open_conversation_window` with a capped exponential backoff (15 ms to 250 ms, governed by the caller's deadline, cancellation, shutdown, or account reset) and use atomic read-or-refresh conversation snapshots (`conversation_account_snapshot_or_refresh`) in `Reader::read_local` to eliminate concurrent-ingest re-dirty races (`#4624`).

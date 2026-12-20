### Breaking changes

- Added SQLite account migration `0267_mobile_push_gossip_resilience` (persisted push join-window jitter draw, bounded announce retry metadata, and `group_push_repair_asks` / `group_push_repair_replies` tables); older binaries reject upgraded account databases (`StorageError::UnsupportedSchemaVersion`) because downgrading across schema migrations is unsupported (`#4666`).
- Extended `storage_sqlite::AccountGroupPushGossipState` with `join_window_jitter_draw`, `announce_retry_count`, and `announce_retry_after_ms`, and updated `SqliteAppStorage::push_gossip_timing_pending` to take `now_ms: i64` (`#4666`).

### Fixed

- Made push token announce and repair gossip resilient to short-lived mobile sessions and restarts: per-group subscription readiness isolates healthy groups from unrelated unreachable relays, join-window progress and randomized jitter draws persist across short sessions with tighter mobile catch-up/settle defaults, responder repair asks and 24-hour rate-limit state survive runtime restarts and `Frozen` NSE wakes, and unresponded post-join kind `447` announces retry with bounded backoff until a peer repair reply arrives (`#4666`).

### Fixed

- Prevent directory relay sync from entering an unbounded lag/rebuild loop by draining and batching up to 64 ready events per worker turn inline via `blocking_directory_task`, running sync passes off the select loop, gating automatic rebuilds on newly added watched users rather than updates to existing users, sizing the directory broadcast buffer to 4,096 events, and replacing lag-triggered `force_rebuild` subscription churn with backed-off (2s to 60s, retrying on failure, 30s quiet reset window) per-endpoint batch catch-up via `fetch_directory_events_with_completion`.

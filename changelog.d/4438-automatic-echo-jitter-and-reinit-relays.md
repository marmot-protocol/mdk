### Security

- Added randomized jitter windows to automatic protocol echoes and periodic beacons to reduce relay timing correlation (`#4438`): post-Welcome `kind:30443` KeyPackage replacement (`5–25 s`), post-join `kind:447` push announces including small groups of 10 or fewer members (`1–30 s` small-group floor, scaling with group size above 10), `kind:448`/`kind:449` push repair replies including rank 0 (`2–10 s` capped to half a repair slot) and inviter push snapshots (`2–20 s`), `kind:463` `ReInit` KeyPackage offers (`5–60 s`), `kind:457` device heartbeats (`61–75 min`), startup own-slot KeyPackage monitoring (`5–45 s`) and periodic sign-in check intervals, linked-device onboarding chat Adds (`1` Add per pass with a `2–10 s` cooldown), `kind:1159` group-recovery retry backoff (`±25%` around `[5, 15, 30, 60, 120] s`), and `SelfRemove` auto-commit jitter (`250–2,000 ms`).

### Changed

- Relaxed `ReInit` proposal validation in `cgka-engine` so an active group admin may migrate `0x8004` (`nostr_routing_v1`) relay lists during a `ReInit` while still enforcing admin authorization, `0x8004` relay-list validation, and mandatory `nostr_group_id` rotation (`#4438`).

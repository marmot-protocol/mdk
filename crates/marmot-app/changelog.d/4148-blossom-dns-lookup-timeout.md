### Fixed

- Bound Blossom host DNS lookups at `BLOSSOM_CANDIDATE_STARTUP_TIMEOUT` (10 seconds), returning `media host DNS lookup failed` and allowing server failover instead of waiting indefinitely on a stalled system resolver (`#4148`).

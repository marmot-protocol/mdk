### Breaking changes

- Account schema migration `0276_attachment_keep_age_index` bumps the account schema version from 275 to 276; older builds supporting only schema versions through 275 refuse to open the upgraded database (`#5202`).

### Fixed

- Finite "Keep media" sweeps now use a trigger-maintained `attachment_acquisition.keep_age` column with a partial index and a read-only `EXISTS` probe before opening a write transaction, keeping empty sweeps lock-free on WAL databases and making both empty sweeps and 64-row backlog drains `O(log N)` regardless of recent retained acquisitions or stale cleaned attachment history rows (`#5202`).

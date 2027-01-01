### Breaking changes

- Account schema migration `0280_recovery_coverage_uncover_indexes` bumps the account schema version from 279 to 280; older builds supporting only schema versions through 279 refuse to open the upgraded database (`#5211`).

### Changed

- `record_coverage_since_tx` (used by `stage_recovery_slice` and `record_recovery_coverage_since`) now uses two partial indexes on `account_recovery_coverage_uncovers` (`account_recovery_coverage_uncovers_account_wide` and covering `account_recovery_coverage_uncovers_route_generation`) in a two-seek `UNION ALL` lookup and caches merged post-mark invalidation ranges per route across multi-slice calls, keeping SQLite lookup work independent of unrelated routes (`#5211`).

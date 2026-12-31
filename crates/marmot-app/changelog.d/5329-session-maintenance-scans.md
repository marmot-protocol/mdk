### Changed

- Eliminated redundant SQLite maintenance, recovery, post-join, and sibling-Welcome scans across `marmot-session`, `storage-sqlite`, and `marmot-app` by adding targeted SQL lookups for recipient recoveries and owed post-join fetches, caching `GroupMaintenanceRows` across due obligations and `epoch_gap_held_groups()` within synchronous passes, skipping empty post-join obligation transactions, and filtering OpenMLS wire payloads out of sibling-Welcome scans (`#5329`).

### Changed

- Eliminated redundant SQLite maintenance, recovery, and post-join scans across `marmot-session`, `storage-sqlite`, and `marmot-app` by adding targeted SQL lookups for recipient recoveries and owed post-join fetches, caching `GroupMaintenanceRows` across due obligations and `epoch_gap_held_groups()` within synchronous passes, and skipping empty post-join obligation transactions (`#5329`).

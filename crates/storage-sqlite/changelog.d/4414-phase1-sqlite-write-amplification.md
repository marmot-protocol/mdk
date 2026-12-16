### Fixed

- **Skipped byte-identical `cgka_group_snapshots` row rewrites (`#4414`)**: `create_group_snapshot` and `create_group_state_snapshot` now compare the newly encoded snapshot bytes against any existing row for `(group_id, name)` and skip `INSERT OR REPLACE` when unchanged, avoiding redundant `secure_delete` overflow-page zeroing and WAL churn while still refreshing immediately whenever any group record or OpenMLS state byte changes.

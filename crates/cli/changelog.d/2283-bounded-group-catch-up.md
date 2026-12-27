### Changed

- `wn groups` and `wn group` now run one bounded `catch_up_group` and retry the group change once when a command hits `group_catching_up` and the group catches up, before failing or applying `--accept-stale` (`#2283`).

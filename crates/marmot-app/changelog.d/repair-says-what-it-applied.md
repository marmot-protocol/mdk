### Breaking changes

- Removed `AccountManager::repair_full_history`. Call the method of the same name on `MarmotAppRuntime`, which takes the
  same argument and gives the same answer. The bindings do not change (mdk#4936).

### Added

- `MarmotAppRuntime::repair_full_history_reporting` is `repair_full_history` that also returns what the repair applied, as
  a `SyncSummary` or, when it failed or stayed incomplete, inside the `SyncFailure` (mdk#4936).

### Fixed

- A full-history repair that compared its whole window with every required relay no longer counts as a failure: it
  publishes no `AccountError` event, and the performance and usage measurements record a success. It still returns
  `BelowRetentionWindow`, because older history stays unsearched (mdk#4936).

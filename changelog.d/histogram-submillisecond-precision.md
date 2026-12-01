### Fixed

- Accumulate app and runtime performance histogram sums in microseconds and bucket on the full `Duration` instead of truncating each sample to whole milliseconds before bucketing and summing.
- Round runtime totals only after combining recording paths, and subtract precise opt-in collection baselines before converting exported app/runtime sums to milliseconds.

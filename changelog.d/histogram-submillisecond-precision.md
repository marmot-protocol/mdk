### Fixed

- Accumulate app and runtime performance histogram sums in microseconds and bucket on the full `Duration` instead of truncating each sample to whole milliseconds before bucketing and summing.

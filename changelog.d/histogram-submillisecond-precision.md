### Fixed

- Accumulate app and runtime performance histogram sums in microseconds and bucket on the full `Duration` instead of truncating each sample to whole milliseconds before bucketing and summing, so OTLP receives fractional sums such as `1.5` ms.
- Round runtime totals only after combining recording paths, and subtract precise opt-in collection baselines before converting exported app/runtime sums to milliseconds.
- Keep unrelated relay totals and collection start times when app/runtime histogram precision changes, and capture completed timing samples atomically with their counts and buckets.
- Keep app/runtime histogram counts, buckets, and start times cumulative when exports alternate between rounded one-shot snapshots and precise periodic snapshots; rounded exports omit the exact sum instead of rebasing the series.

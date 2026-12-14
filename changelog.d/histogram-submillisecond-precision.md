### Breaking changes

- `RelayTelemetryExporter::export_once_with_app_performance` with `Some(snapshot)` now omits app and runtime histogram OTLP sums (and a non-empty snapshot baseline keeps sums omitted for that collection period) because snapshots only carry rounded millisecond sums. Callers exporting app or runtime histograms directly should switch to `RelayTelemetryExporter::export_once_with_app_performance_recorder` to keep exact sums.

### Fixed

- App and runtime performance histograms keep sub-millisecond precision: sums are no longer truncated per sample, samples are bucketed on their full duration, and saturated `sum_ms` snapshots cap at `u64::MAX / 1_000` ms. Sums and percentiles for fast operations rise between builds.

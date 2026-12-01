### Changed

- App performance counters and timings, including maintenance spans, now require the `app-performance-telemetry` build feature. Without it, Rust, UniFFI, and C snapshots keep their shape but return zero counters, empty histograms, and no runtime series. OTLP builds without the feature still export relay metrics; product analytics is unchanged.

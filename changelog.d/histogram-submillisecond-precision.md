### Fixed

- App and runtime performance histograms keep sub-millisecond precision: sums are no longer truncated per sample and samples are bucketed on their full duration. Sums and percentiles for fast operations rise between builds.

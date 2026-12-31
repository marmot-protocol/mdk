### Breaking changes

- `transport-nostr-adapter`: `CompareRequest` and `CompareRelay` name what is compared by the new `CompareScope`, which can hold several groups, instead of `SweepRoute`. `CompareScope::from(&route)` converts, and `CompareReport` gains `last_fetch_width` and `rate_limit_wait_until` (`#5119`).
- `transport-nostr-adapter`: `CompareSink::admit` now receives only the event wire bytes attributed to the admitted events in each batch; wire bytes from discarded, dropped, unsolicited, invalid, oversized, or interrupted frames are excluded from `CompareSink::admit` totals and reported through `CompareReport::unadmitted_bytes`, so consumers must sum sink `fetched_bytes` and `CompareReport::unadmitted_bytes` for total wire bytes (`#5119`).

### Added

- `transport-nostr-adapter`: `SliceBudget`, `SweepRelay::fetch_slice_with_budget`, and `SweepRelay::take_fetched_events` let solo sweeps bound every internal slice request (including remembered-page probes and post-AUTH retries) by remaining event and cumulative wire-byte allowances and meter all read slice `EVENT` frames separately (`#5119`).

### Fixed

- `transport-nostr-adapter`: a relay's NIP-77 comparison set of exactly its published `max_limit` no longer counts as whole in either range comparisons (`run_comparison`) or single-second saturated-second proofs (`fetch_second`, which now returns `SecondReply::Unproven`). A relay that cut the set there said nothing, and older events could be marked as fetched (`#5119`).

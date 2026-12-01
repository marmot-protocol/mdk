### Added

- `OutboundFanout::record_target_failure_at`: records a per-target publish failure using the supplied millisecond wall clock and refreshes `target_last_attempt_at_ms` when the failure is recorded and the target remains outstanding, while preserving `first_attempt_at_ms`.
- `OutboundFanout::target_endpoint`: checked accessor returning `Option<&TransportEndpoint>` for a target index.

### Fixed

- Validated serialized `OutboundFanout` target arrays on deserialization (`target_statuses` matching `endpoints.len()` and non-empty metadata vectors matching length) so corrupt rows fail deserialization rather than panicking later on out-of-bounds access.

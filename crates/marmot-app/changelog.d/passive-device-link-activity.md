### Added

- `MarmotAppRuntime::device_link_activity` returns published incoming device-link attempts (`DeviceLinkAttempt` and `DeviceLinkAttemptState`) without advancing pairing or invoking the signer. Refresh on `DeviceLinkActivityChanged`.

### Breaking changes

- `MarmotAppEvent` gains `DeviceLinkActivityChanged`. Update exhaustive event matches; `DeviceLinkChanged` retains its interactive snapshot timing.

### Added

- Read published incoming device-link activity without starting pairing work or asking an external signer to sign. Refresh it on the new `DeviceLinkActivityChanged` event, which fires before the worker waits on the signer; `DeviceLinkChanged` keeps its timing.

### Breaking changes

- `MarmotEventFfi` gains `DeviceLinkActivityChanged { account_id_hex, account_label }`; update exhaustive event switches and regenerate bindings alongside the native library.

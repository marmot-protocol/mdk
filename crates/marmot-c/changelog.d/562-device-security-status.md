### Added

- `marmot_device_security_status` writes an owned `MarmotDeviceSecurityStatus` (nested `MarmotDeviceGroupSecurity`, `MarmotDeviceGroupDeviceKey` and `MarmotKeyPackageSlotStatus`), freed with `marmot_device_security_status_free`. Regenerate `marmot.h` and use the matching library (`marmot#562`).

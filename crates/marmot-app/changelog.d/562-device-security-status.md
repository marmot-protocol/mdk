### Added

- `MarmotAppRuntime::device_security_status` returns a `DeviceSecurityStatus` for a device-group security screen: the trusted device group's id, ciphersuite and required app components with the account post-quantum key each roster device's leaf carries (`DeviceGroupSecurity`, `DeviceGroupDeviceKey`), this device's own account post-quantum key, and one `KeyPackageSlotStatus` per configured ciphersuite, primary first. Keys are SHA-256 hashes; the read returns no secret (`marmot#562`).

### Added

- `wn devices status` shows the device group's id, ciphersuite and required components, the SHA-256 of the account post-quantum key each device's leaf carries, this device's own key, and each KeyPackage slot, so testers can compare devices after linking (`marmot#562`).

### Changed

- `wn keys maintenance-status` also lists every configured KeyPackage slot, the `0x0020` secondary included, in a new `key_package_slots` JSON field and one plain line per slot; `key_package_maintenance` still holds the primary slot's lifecycle (`marmot#562`).

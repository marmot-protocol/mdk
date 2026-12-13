### Added

- `device_security_status` returns a `DeviceSecurityStatusFfi` for a device-group security screen: the trusted device group's id, ciphersuite and required app components, the account post-quantum key each roster device's leaf carries, this device's own key, and each KeyPackage slot (primary first) with whether it is published. Keys are SHA-256 hashes, as `peer_pq_key_alerts` shows them (`marmot#562`).

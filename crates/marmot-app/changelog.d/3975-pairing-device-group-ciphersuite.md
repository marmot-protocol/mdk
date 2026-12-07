### Changed

- Enforced device-group ciphersuite matching and `own_signature_key_for_ciphersuite` selection in device pairing and device-group creation so new device groups adopt the confirmed KeyPackage's ciphersuite when supported (`#3975`).
- Validated handed-over private KeyPackage device tags under the device group's active ciphersuite (`#3975`).

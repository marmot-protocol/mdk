### Breaking changes

- Added public field `supported_ciphersuites: Vec<u16>` to `MarmotAppConfig` (use `MarmotAppConfig::white_noise().with_supported_ciphersuites(...)` or `..Default::default()`).

### Added

- `MarmotAppConfig::with_supported_ciphersuites`, multi-suite KeyPackage inventory projection across primary and derived secondary slots, sign-in classification/pairing and compromise checks for secondary slots, and removed-device secondary slot withdrawal.

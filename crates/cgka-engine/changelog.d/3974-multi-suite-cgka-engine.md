### Added

- Added the non-default `pq-ciphersuites-experimental` Cargo feature and multi-suite `EngineBuilder::supported_ciphersuites` API alongside explicit-suite group, KeyPackage, lifecycle, and history-key helpers while retaining `[DEFAULT_CIPHERSUITE]` (`[0x0001]`) by default and continuing to reject off-spec non-`0x0001` classical suites (#3974).

### Changed

- Updated `Engine` group hydration, Welcome admission, commit staging, self-updates, recovery signing/validation (bounded up to `MAX_GROUP_RECOVERY_SIGNATURE_BYTES`), and `device-tag-v1` production to derive suites from each group's MLS ciphersuite and sign via `ProviderSigner` across schemes; reopening without a stored group's suite configured quarantines it as `OpenMlsLoadFailed` until re-enabled (#3974).

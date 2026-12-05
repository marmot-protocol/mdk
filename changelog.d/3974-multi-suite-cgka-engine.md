### Added

- Added the non-default `pq-ciphersuites-experimental` Cargo feature and multi-suite `EngineBuilder::supported_ciphersuites` configuration to `cgka-engine`, alongside explicit-suite group, KeyPackage, history-key, and signature accessors while keeping default builds and unfeatured production configurations strictly on `0x0001` (and keeping off-spec classical suites rejected) (#3974).

### Changed

- Plumbed per-group ciphersuites across `cgka-engine` group hydration, commits, self-updates, Welcome admission (including supplied ratchet trees), KeyPackage lifecycle tracking, recovery signing/validation (alongside bounded non-Ed25519 grant signatures up to `MAX_GROUP_RECOVERY_SIGNATURE_BYTES` in `cgka-traits`), and `device-tag-v1` signing so one account can concurrently operate classical and post-quantum MLS groups (#3974). Reopening an engine without a stored group's suite configured quarantines that group as `OpenMlsLoadFailed` until re-enabled.

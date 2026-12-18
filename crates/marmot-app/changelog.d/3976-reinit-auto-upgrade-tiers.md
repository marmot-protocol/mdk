### Breaking changes

- Added `MarmotAppConfig::reinit_auto_upgrade_tiers` (`ReInitAutoUpgradeTiers`; direct messages and multi-member groups both on by default) and `with_reinit_auto_upgrade_tiers` (`Part of #3976`).

### Added

- Automatic post-quantum `ReInit` upgrade behind the `supported_ciphersuites` gate; `kind 462`/`463` never project as messages, previews, unread counts or notifications, and are reserved from custom sends (`Part of #3976`).

### Changed

- The `ReInit` component (`0x8010`) is advertised only while a ciphersuite a `ReInit` may upgrade to is configured (`Part of #3976`).

### Fixed

- The Phase 2 creator projects and subscribes the `ReInit` successor without reopening (`Part of #3976`).

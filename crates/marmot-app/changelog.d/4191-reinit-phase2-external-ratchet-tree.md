### Added

- `ReInit` Phase 2 runs in the app's maintenance and puts the successor's ratchet tree on Blossom when the inline Welcome would pass 64 KiB or a relay's limit, as a founding create does (#4191).

### Changed

- `MarmotAppConfig::reinit_auto_upgrade_tiers` defaults to both tiers; the `supported_ciphersuites` gate (#3973) still decides whether anything upgrades (#4191).

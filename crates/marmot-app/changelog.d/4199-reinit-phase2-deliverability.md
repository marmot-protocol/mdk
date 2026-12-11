### Changed

- `MarmotAppConfig::reinit_auto_upgrade_tiers` defaults to both tiers; the `supported_ciphersuites` gate (#3973) still decides whether anything upgrades, and an automatic upgrade commits Phase 1 only once its Phase 2 can reach every member, inline or through a deployment Blossom endpoint (#4199).

### Fixed

- A ratchet-tree upload to Blossom gives up on an endpoint after a minute plus a second per 64 KiB instead of the 15-minute media-file floor, so a stalled endpoint no longer holds the account worker (#4199).
- A Blossom endpoint that no canonical `blossom-v1` locator can name is no longer chosen for a ratchet-tree upload (#4199).

### Breaking changes

- `cgka-traits`: `ReInitAutoUpgrade` has a new `undeliverable: Option<ReInitPhase2Undeliverable>` field, the reason its last due Commit was held; struct literals must set it (#4199).

### Added

- `cgka-engine`: `CgkaEngine::measure_reinit_phase2_before_commit` measures the Phase 2 Welcomes a `ReInit` would send, inline and with the ratchet tree by reference, before its Phase 1 Commit and without writing anything (#4199).
- `marmot-session`: `AccountDeviceSession::measure_reinit_phase2_before_commit` and `AccountDeviceRuntime::set_reinit_phase2_tree_by_reference` (#4199).

### Changed

- **Automatic post-quantum upgrade of multi-member groups (`marmot-app`)**: `MarmotAppConfig::reinit_auto_upgrade_tiers` now defaults to both tiers, still behind the `supported_ciphersuites` gate (#3973). An automatic upgrade commits its Phase 1 only when the Welcome its Phase 2 would send fits every member's relays: inline, or with the ratchet tree on Blossom when the deployment has a Blossom endpoint and every member takes the tree by reference (`0xF2E1`). Otherwise the group stays on its ciphersuite, its schedule records why, and the upgrade retries later (#4199).

### Fixed

- **`cgka-engine`**: abandoning a `ReInit`'s Phase 2 (dismissed, past its deadline, or lapsed) now deletes the staged successor's MLS state and condemns its unreleased ratchet-tree blob, instead of leaving them until another attempt (#4199).
- **`marmot-app`**: a ratchet-tree upload to Blossom (founding create, invite, sibling add, `ReInit` Phase 2) gives up on an endpoint after a minute plus a second per 64 KiB instead of the 15-minute media-file floor, so a stalled endpoint no longer holds the account worker for up to half an hour (#4199).
- **`marmot-app`**: a Blossom endpoint that no canonical `blossom-v1` locator can name (an upper-case host or a default port, for example) is no longer chosen for a ratchet-tree upload, so a group's policy falls back to the deployment's endpoints instead of uploading a tree no one can fetch (#4199).

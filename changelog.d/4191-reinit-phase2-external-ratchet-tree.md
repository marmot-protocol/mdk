### Breaking changes

- `cgka-engine`: removed `CgkaEngine::complete_reinit_phase2_with_ratchet_tree_mode`. `complete_reinit_phase2` builds Phase 2 with the ratchet tree inline; a tree by reference is staged with `prepare_reinit_phase2_reference`, uploaded by the caller, and committed with `commit_prepared_reinit_phase2` (or dropped with `abort_prepared_reinit_phase2`) (#4191).
- `cgka-conformance-simulator`: `HarnessClient::publish_reinit_welcomes` takes the `ReInitPhase2Output`, so it can release the Welcomes' ratchet-tree reference (#4191).

### Added

- **Post-quantum upgrade of multi-member groups (`marmot-app`)**: a `ReInit`'s Phase 2 now puts the successor's ratchet tree on Blossom when the inline Welcome would pass 64 KiB or a relay's limit, choosing the mode the way a founding create does, and members join through the existing ratchet-tree fetch. Large post-quantum groups can therefore upgrade themselves (#4191).
- `marmot-session`: `AccountDeviceRuntime::set_reinit_phase2_by_host` and the Phase 2 steps a host drives (`take_owed_reinit_phase2`, `measure_reinit_phase2_inline_welcomes`, `prepare_reinit_phase2_reference`, `commit_prepared_reinit_phase2`, `abort_prepared_reinit_phase2`, `reinit_phase2_failed`); `AccountDeviceEffects::absorb_account_effects` is public (#4191).

### Changed

- **`marmot-app`**: `MarmotAppConfig::reinit_auto_upgrade_tiers` now defaults to both tiers, so multi-member groups upgrade too once a device is configured for a post-quantum ciphersuite (the default-off #3973 gate) (#4191).

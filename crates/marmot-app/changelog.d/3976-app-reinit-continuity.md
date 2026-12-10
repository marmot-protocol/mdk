### Added

- Advertised `GROUP_REINIT_COMPONENT_ID` (`0x8010`) in `MarmotApp::supported_app_component_ids()` / KeyPackage capabilities (`Part of #3976`).
- Wired `AppClient::stitch_reinit_continuity_and_sync` across open, sync, and local-effect checkpoints with multi-hop push retirement, rotated push registration queuing, `archived` mirror carry-over, and `Removed` / `SnapshotRefresh` projection updates (`Part of #3976`).
- Added transparent `ReInit` lineage head resolution across `MarmotApp`, `AppClient`, `ReadState`, `MarmotAppRuntime`, `ConversationWindow`, `subscribe_{messages,timeline_messages,chats,group_state}`, drafts, pin/mute/archive/read markers, and origin-hop encrypted media secret lookup, while rejecting stale local submissions targeting retired predecessors (`Part of #3976`).

### Changed

- Filtered stitched superseded predecessors from `MarmotApp::groups()` and `routing_for()`, kept exact-hop guards on terminal projection paths, and updated `founding_welcome_sizes.json` for `0x8010` advertisement (`Part of #3976`).

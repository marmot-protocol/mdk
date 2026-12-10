### Added

- **SQLite `ReInit` lineage query & origin APIs (`storage-sqlite`)**: Exported `AppReInitContinuityEdge` and added public `SqliteAppStorage::{resolve_reinit_lineage_head_hex, resolve_reinit_lineage_head_hex_rw, reinit_lineage_chain_hex, list_reinit_continuity_edges, message_origin_group_id_hex}` helpers so app/runtime callers resolve multi-hop `ReInit` heads and encrypted media source epochs without bypassing storage encapsulation (`Part of #3976`).
- **App `ReInit` continuity, `0x8010` capability advertisement & transparent resolution (`marmot-app`)**: Advertised `GROUP_REINIT_COMPONENT_ID` (`0x8010`) in default KeyPackage capabilities, wired automatic multi-hop stitching and archival carry-over (`stitch_reinit_continuity_and_sync`) into open/sync/checkpoint paths, updated `ReadState` and `MarmotAppRuntime` worker/window/subscription/local-submission paths to follow `ReInit` lineage heads transparently, rejected stale pre-reinit queued submissions, and resolved cross-hop encrypted media secrets by origin group (`Part of #3976`).

### Changed

- **`ReInit` predecessor lifecycle projection & routing (`marmot-app`)**: Hid stitched superseded predecessors from `MarmotApp::groups()` and `routing_for()`, emitted `Removed` / `SnapshotRefresh` projection updates on stitch, kept exact-hop lookup guards for unjoined terminal projection, and documented the continuity behavior in UniFFI/C READMEs and API guide (`Part of #3976`).

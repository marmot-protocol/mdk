### Added

- Exported `AppReInitContinuityEdge` from crate root and added public `SqliteAppStorage::{resolve_reinit_lineage_head_hex, resolve_reinit_lineage_head_hex_rw, reinit_lineage_chain_hex, reinit_lineage_chain_hex_rw, list_reinit_continuity_edges, message_origin_group_id_hex}` continuity lookup APIs (`Part of #3976`).
- Added `#[cfg(any(test, feature = "test-support"))]` `SqliteAppStorage::hold_all_connections_for_test` to lock both primary RW and WAL read-only companion connections in `marmot-app` `ReadState` responsiveness tests (`Part of #3976`).

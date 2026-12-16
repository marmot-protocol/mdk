### Breaking changes

- Account schema migration `0264_binary_group_fanout_records` gates binary `MDKGR` v1, `MDKTF` v1, and `MDKS` v3 writes so older binaries capped at schema `263` refuse upgraded databases with `UnsupportedSchemaVersion` instead of failing JSON decode; existing databases upgrade lazily without rewriting legacy rows.

### Changed

- Added compact version-prefixed binary codecs (`MDKGR` v1 for `cgka_groups` and `MDKS` v3 snapshots, `MDKTF` v1 for `cgka_transport_fanout`) with transparent fallback to legacy JSON and `MDKS` v2 records.
- Compacted terminal Welcome rows in `cgka_transport_fanout` to metadata-only and stripped dead `rewrap_material` from settled `OutboundWelcome` rows once delivery is complete, unreferenced by `cgka_outbound_fanout`, and `Processed`.

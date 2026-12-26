# AGENTS.md - crates/storage-sqlite/src/protocol/openmls_storage

Map for the custom OpenMLS SQLite storage adapter.

## Modules

| Module | Owns |
| --- | --- |
| `../openmls_storage.rs` | `SqliteOpenMlsStorage` handle, error type, and module wiring. |
| `provider.rs` | Direct implementation of OpenMLS's storage trait surface. |
| `value_store.rs` | Generic SQLite row read/write/list/delete helpers and value encoding dispatch. |
| `value_codec_v3.rs` | Pure-Rust compact binary + blob-deduplicating serde codec (`VALUE_ENCODING_V3_PREFIX`). |
| `labels.rs` | Stable labels, sensitivity classes, and key construction helpers. |

## Rules

- Keep the large OpenMLS trait implementation isolated in `provider.rs`.
- Add new labels in `labels.rs`; do not inline ad hoc byte strings in provider methods.
- Keep group-scoped values tagged with `group_key` so snapshots and group delete can operate by group.
- Value encoding: new writes (including KeyPackage rows) use the v3 compact binary + blob-deduplicating codec behind
  `VALUE_ENCODING_V3_PREFIX` (`0x00 0x03`); legacy v2 MessagePack (`0x00 0x02`) and serde_json rows keep decoding
  indefinitely until their next write replaces them. `stored_key_package_bundles` decodes rows through the same value
  codec and verifies lookup keys in one pass instead of exposing raw serialized bytes. Schema migrations treat these
  blobs as opaque unless a deliberate storage-format migration is being written.

- Construct the OpenMLS handle outside a transaction, before installing group-write accounting: its TEMP legacy-key
  triggers must survive every engine rollback and their creation must not count as a committed product write.
- Cache legacy-key absence only when observed outside a transaction, or refresh it after the engine owner's commit
  through `SharedConnection::after_commit`. Rollback discards the refresh. TEMP INSERT/UPDATE triggers invalidate on
  local legacy-key imports, including rolled-back imports; `PRAGMA data_version` detects other connections' commits.
  Probe the complement of the current-key prefix with primary-key range seeks, never a row-wise prefix scan.

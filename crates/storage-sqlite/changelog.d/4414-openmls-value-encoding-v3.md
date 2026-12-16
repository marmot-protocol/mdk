### Breaking changes

- Added no-op schema migration `0263_openmls_values_v3` to gate downgrade refusal (`StorageError::UnsupportedSchemaVersion`) for older binaries that cannot decode `[0x00, 0x03]` `openmls_values` rows. Existing databases upgrade automatically and lazily without rewriting rows (Part of `#4414`).

### Changed

- Added additive v3 compact binary + per-value byte-blob deduplication encoding (`0x00 0x03`) for `openmls_values` (excluding `KeyPackage` bundles, which remain JSON), eliminating MessagePack `uint`-array bloat and collapsing repeated past-epoch post-quantum member keys in `MessageSecrets` while preserving indefinite reads of legacy JSON and v2 (`0x00 0x02`) rows (Part of `#4414`).

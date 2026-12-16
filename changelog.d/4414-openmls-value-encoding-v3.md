### Breaking changes

- **OpenMLS value encoding v3 (`storage-sqlite`)**: added no-op schema migration `0263_openmls_values_v3` so older binaries without the v3 decoder refuse to open upgraded databases cleanly (`StorageError::UnsupportedSchemaVersion`) rather than misreading `[0x00, 0x03]` rows. Downgrading a database after opening it on this release is unsupported; upgrading existing databases is automatic and lazy without rewriting tables (Part of `#4414`).

### Changed

- **Compact binary and deduplicated OpenMLS storage (`storage-sqlite`)**: new `openmls_values` writes use an additive v3 binary encoding (`0x00 0x03`) that stores byte slices directly instead of integer arrays and deduplicates repeated byte blobs (>= 32 bytes) within each value. On a 50-member post-quantum (`0x0020`) group with five retained past epochs, this shrinks `MessageSecrets` from ~956 KB to ~143 KB (-85%) and `Tree` by ~32%, while continuing to read legacy JSON and v2 (`0x00 0x02`) rows lazily until their next write (Part of `#4414`).

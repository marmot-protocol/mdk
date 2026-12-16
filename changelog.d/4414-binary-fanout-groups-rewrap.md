### Breaking changes

- `storage-sqlite` advances account schema version to `264` (`0264_binary_group_fanout_records`) to gate the new binary record envelopes (`MDKGR` v1, `MDKTF` v1, `MDKS` v3, `MDKPQRW` v1). Existing `0.23.0` and `0.24.0-rc.*` databases upgrade transparently on open without rewriting legacy rows, while older `0.24.0-rc.*` binaries capped at schema `263` refuse to open upgraded databases with `UnsupportedSchemaVersion`.

### Changed

- Encoded `cgka_groups`, `cgka_group_snapshots` / `cgka_group_state_checkpoints` (`MDKS` v3), `cgka_transport_fanout`, and `PqWelcomeRewrapMaterial` (inside `cgka_messages`) using compact version-prefixed binary envelopes (`MDKGR` v1, `MDKTF` v1, `MDKPQRW` v1) instead of JSON decimal byte arrays, cutting encoded record sizes by `~3.3x–3.7x` while preserving transparent read compatibility for legacy JSON and `MDKS` v2 records.
- Compacted genuinely terminal Welcome rows in `cgka_transport_fanout` to metadata-only (and stripped dead `rewrap_material` from settled `cgka_messages` rows) atomically once delivery policy is met, every target is terminal, the Welcome is `Processed`, and no `cgka_outbound_fanout` row still references it, eliminating tens of megabytes of retained Welcome payloads in large PQ groups while preserving crash-recovery, `owed-welcome`, and 24-hour secondary catch-up semantics.

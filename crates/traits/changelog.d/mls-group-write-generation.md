### Added

- `StorageProvider::mls_group_write_generation`, the OpenMLS write generation narrowed to one group's loadable state. It defaults to `mls_write_generation`, so existing backends keep their behavior.

### Changed

- `canonical_event_id` streams its canonical JSON preimage into SHA-256 instead of building a `serde_json::Value`; ids are unchanged.

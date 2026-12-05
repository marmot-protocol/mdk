### Added

- Exported `MAX_GROUP_RECOVERY_SIGNATURE_BYTES` (8 KiB) for bounded non-Ed25519 group recovery grant signatures (#3974).

### Changed

- Relaxed `GroupRecoveryMessage::validate` to accept device signature lengths from `1` through `MAX_GROUP_RECOVERY_SIGNATURE_BYTES` bytes so post-quantum recovery grants round-trip through the codec while engines retain exact 64-byte validation for Ed25519 groups (#3974).

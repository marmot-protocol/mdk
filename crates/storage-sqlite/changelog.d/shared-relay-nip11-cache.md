### Breaking changes

- Shared storage schema migration `0008_relay_nip11_cache` advances `shared_schema_migrations` from version 7 to version 8 to create `relay_nip11_cache` for installation-wide public NIP-11 relay metadata and runtime-learned relay limits; older readers reject upgraded `shared.sqlite3` files with `StorageError::UnsupportedSchemaVersion` (`Part of #4637`).

### Added

- Added `SqliteSharedStorage::{get_relay_nip11, get_relay_nip11_many, upsert_relay_nip11, note_learned_relay_limits, prune_expired_relay_nip11}` and supporting public types (`CachedRelayNip11`, `CachedRelayNip11Document`, `RelayNip11Status`, `LearnedRelayLimits`, `LearnedRelayMaxEventBytes`, `LearnedRelayMinPowDifficulty`) with bounded display metadata, 512-entry capacity eviction, and privacy-safe `Debug` redaction (`Part of #4637`).

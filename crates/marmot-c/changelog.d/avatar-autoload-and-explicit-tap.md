### Added

- `marmot_request_explicit_avatar_assets`: C ABI wrapper for explicit user-tap avatar loading that bypasses `HeldForPolicy`, queues durable cache acquisition, and persists owner approval. Free the returned list with `marmot_avatar_asset_list_free`. Requires matching `marmot.h` and library.

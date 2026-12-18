### Added

- Added `CanonicalPushLeafV2`, `GroupPushV2Context`, and `Engine::group_push_v2_context` (with `group_push_v2_context_from_mls_group`) exposing the canonical ratchet tree's `0x8013` leaf instances, `0xf2e3` capability flags, `signature_key` SHA-256 digests, `0x8011` / PQ anti-downgrade flags, and rollback horizon (`max_rewind_commits`) (`#4159`, `marmot#460`).

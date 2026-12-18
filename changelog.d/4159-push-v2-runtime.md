### Breaking changes

- Added account database migration `0252_push_v2_state` (`push_server_kem_configs`, `group_push_tokens_v2`, `group_push_token_tombstones_v2`), advancing SQLite schema version to 252; older binaries reject upgraded account databases (`StorageError::UnsupportedSchemaVersion`).
- `marmot-app`: `MarmotAppConfig` gains the public field `require_push_v2_only`; struct literals must set it or use `..Default::default()`.
- `marmot-app`: groups that require `0x8011`, use a post-quantum ciphersuite, or run under `require_push_v2_only` reject inbound `marmot-push-v1` gossip and stop publishing v1 push records.
- `marmot-app`: every leaf now advertises `0x8013` and `0xf2e3`, so existing groups schedule one leaf-refresh SelfUpdate after upgrade and after each Welcome join.

### Added

- Implemented **PR 3.3b** (`marmot-push-v2` runtime gossip, rollback-horizon tombstones, authenticated server KEM configuration, and additive bindings, closing `#4159`, `marmot#460`, part of `marmot#413`):
  - `cgka-engine`: added `CanonicalPushLeafV2`, `GroupPushV2Context`, and `Engine::group_push_v2_context`, a canonical ratchet-tree and convergence-policy snapshot of `0x8013` / `0xf2e3` / `signature_key` bindings and the rollback horizon.
  - `storage-sqlite`: added migration `0252_push_v2_state` storing authenticated `0x647a` (`MLKEM768-X25519`) server KEM keys, v2 push token records and signed removal tombstones with `inactive_since_epoch` rollback-horizon retention, branch-rewind reactivation, post-horizon purge, and stitched ReInit/forget/wipe cleanup.
  - `marmot-app`: added authenticated `set_push_server_kem_public_key`, `push_server_kem_config`, `upsert_and_share_push_registration_v2`, and `MarmotAppConfig::require_push_v2_only`; wired full v2 token gossip/announce/reshare/repair/removal (`447`/`448`/`449`), strict v2 trigger preference (`446`) without mixing v1/v2 chunks, coexistence v1 fallback & v1 retirement once all leaves advertise `0xf2e3`, `signature_key` rotation reconciliation, ReInit predecessor/successor continuity, and fail-closed `marmot-push-v1` anti-downgrade in `0x8011`, PQ ciphersuite, and `require_push_v2_only` groups.
  - `marmot-uniffi` & `marmot-c`: added additive `PushServerKemConfigFfi`, `Marmot::{push_server_kem_config, set_push_server_kem_public_key, upsert_push_registration_v2}`, `MarmotPushServerKemConfig`, and `marmot_{push_server_kem_config, push_server_kem_config_free, set_push_server_kem_public_key, upsert_push_registration_v2}` while keeping existing v1 APIs backwards-compatible.

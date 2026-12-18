### Breaking changes

- Added account schema migration `0252_push_v2_state` creating `push_server_kem_configs`, `group_push_tokens_v2`, and `group_push_token_tombstones_v2` (schema version 252); older readers refuse upgraded account databases (`#4159`).

### Added

- Added `AccountPushServerKemConfig`, `AccountGroupPushTokenV2`, `AccountGroupPushTokenTombstoneV2`, `AccountPushLeafBindingV2`, and `PushV2ReconcileOutcome`, along with `SqliteAppStorage` server KEM config reads and writes (`push_server_kem_config`, `upsert_push_server_kem_config`), v2 registration queueing (`upsert_push_registration_with_kem`, `queue_push_registration_shares`), active token/tombstone projection (`apply_group_push_token_v2`, `apply_group_push_token_v2_tombstone`, `active_group_push_tokens_v2`, `active_group_push_token_tombstones_v2`, `max_own_push_v2_owner_ts`), rollback-horizon leaf reconciliation / rewind reactivation / purge (`reconcile_group_push_v2_leaves`), and ReInit/forget/wipe cleanup (`#4159`, `marmot#460`).
